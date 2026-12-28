//! CrowdStrike Falcon Spotlight active vulnerability scanner rule (`IAN-510`, `ISM-1808`).
//!
//! Evaluates active Falcon hosts (`GET /devices/combined/devices/v1`: `last_seen`,
//! `reduced_functionality_mode`, `groups`, `tags`) alongside Falcon Spotlight vulnerability
//! evaluations (`GET /spotlight/combined/vulnerabilities/v1`: `updated_timestamp`,
//! `created_timestamp`, `status`, `cve`, `host_info`). Every run stores full structured evidence
//! in the database receipt and attaches compact `O(1)` [`JudgedInputs`] plus recorded settings to
//! [`CheckResult`] so both [`RuleReceipt::replay_recorded`] and portable check replay reproduce
//! the exact outcome offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::rule_support::{self, checked_inc};
use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Host, Inputs, MAX_CLOCK_SKEW, Outcome, SOURCE, SourceError,
    SpotlightExposureClaim, SpotlightHostExposure, SpotlightSummary, VULNERABILITIES_SCOPE,
    coverage_reason, latest_by_id, rebuilt_coverage, source_error_detail, summarize_spotlight,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{Judge, Judged},
    },
    device_roster,
    test_settings::{
        self, Bounds, Control, Fixed, Kind, MAX_DAYS, Parameter, ParameterInput,
        RuleParameterInput, RuleParameters, Settings, Sourced,
    },
};

pub const RULE_ID: &str = "crowdstrike-falcon-spotlight-scanner-active";
pub const RULE_VERSION: &str = "crowdstrike-falcon-spotlight-scanner-active@1";
pub const SCOPES: [&str; 2] = [HOSTS_SCOPE, VULNERABILITIES_SCOPE];

/// Essential Eight daily scanning cadence for internet-facing hosts (`ISM-1701`, 24 hours).
pub const DEFAULT_INTERNET_FACING_MAX_SEEN_HOURS: u32 = 24;
/// Essential Eight fortnightly scanning cadence for internal hosts (`ISM-1702`, 14 days).
pub const DEFAULT_INTERNAL_MAX_SEEN_DAYS: u16 = 14;

/// Research parameter names reported in `missing_parameters` and observations.
pub const MAX_EVALUATION_AGE_PARAMETER: &str = "maxEvaluationAgeDays";
pub const INTERNET_FACING_MAX_SEEN_PARAMETER: &str = "internetFacingMaxSeenHours";
pub const INTERNAL_MAX_SEEN_PARAMETER: &str = "internalMaxSeenDays";

const HOSTS_ENDPOINT: &str = "GET /devices/combined/devices/v1";
const SPOTLIGHT_ENDPOINT: &str = "GET /spotlight/combined/vulnerabilities/v1";
const PARTIAL_COVERAGE_NOTE: &str = "Partial coverage: CrowdStrike Falcon Spotlight is a cloud-managed zero-scan vulnerability engine with no local vulnerability database file and no public standalone vulnerability-database version endpoint; this check covers Falcon-sensor hosts only.";

/// Maximum age in whole days for the newest Spotlight `updated_timestamp` evaluation. Neither
/// `ISM-1808` nor CrowdStrike Spotlight publishes a universal numeric threshold, so it starts
/// unset.
pub const MAX_EVALUATION_AGE_DAYS: Parameter = Parameter {
    key: "max_evaluation_age_days",
    label: "Maximum Spotlight evaluation age",
    description: "Maximum age in whole days allowed for the newest CrowdStrike Falcon Spotlight vulnerability evaluation timestamp.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days",
    ignore_case: false,
};

/// Maximum age in whole hours since `last_seen` for internet-facing Falcon hosts.
pub const INTERNET_FACING_MAX_SEEN_HOURS: Parameter = Parameter {
    key: "internet_facing_max_seen_hours",
    label: "Internet-facing host max seen (hours)",
    description: "Maximum age in whole hours since last_seen for internet-facing Falcon hosts.",
    kind: Kind::Label,
    default: Some(Sourced {
        value: Fixed::Hours(DEFAULT_INTERNET_FACING_MAX_SEEN_HOURS),
        source: "ACSC Information Security Manual (Essential Eight)",
        version: "ISM-1701 (v2026.09.4)",
    }),
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

/// Maximum age in whole days since `last_seen` for internal Falcon hosts.
pub const INTERNAL_MAX_SEEN_DAYS: Parameter = Parameter {
    key: "internal_max_seen_days",
    label: "Internal host max seen (days)",
    description: "Maximum age in whole days since last_seen for internal Falcon hosts.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_INTERNAL_MAX_SEEN_DAYS),
        source: "ACSC Information Security Manual (Essential Eight)",
        version: "ISM-1702 (v2026.09.4)",
    }),
    valid_name: test_settings::valid_positive_days,
    name_hint: "positive whole days",
    ignore_case: false,
};

/// Optional Falcon host group IDs identifying internet-facing hosts.
pub const INTERNET_FACING_HOST_GROUPS: Parameter = Parameter {
    key: "internet_facing_host_groups",
    label: "Internet-facing host groups",
    description: "Optional Falcon host group IDs identifying internet-facing hosts evaluated under internet_facing_max_seen_hours.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host group ID",
    ignore_case: true,
};

/// Optional Falcon host grouping tags identifying internet-facing hosts.
pub const INTERNET_FACING_HOST_TAGS: Parameter = Parameter {
    key: "internet_facing_host_tags",
    label: "Internet-facing host tags",
    description: "Optional Falcon host tags identifying internet-facing hosts evaluated under internet_facing_max_seen_hours.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host tag",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_EVALUATION_AGE_DAYS,
        INTERNET_FACING_MAX_SEEN_HOURS,
        INTERNAL_MAX_SEEN_DAYS,
        INTERNET_FACING_HOST_GROUPS,
        INTERNET_FACING_HOST_TAGS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_EVALUATION_AGE_DAYS.key,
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
        key: INTERNET_FACING_MAX_SEEN_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: INTERNAL_MAX_SEEN_DAYS.key,
        input: ParameterInput {
            control: Control::Days,
            bounds: Some(Bounds {
                min: 1,
                max: Some(MAX_DAYS as u32),
            }),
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
    title: "CrowdStrike Falcon Spotlight actively evaluates host vulnerabilities against its cloud vulnerability database",
    statement: "Active CrowdStrike Falcon hosts must report healthy telemetry within cadence and Falcon Spotlight must return recent vulnerability evaluations. Partial coverage: Falcon Spotlight is a cloud-managed zero-scan engine with no local database file or public standalone vulnerability-database version endpoint, covering Falcon-sensor hosts only.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Active CrowdStrike Falcon hosts (GET /devices/combined/devices/v1) and Falcon Spotlight vulnerability evaluations (GET /spotlight/combined/vulnerabilities/v1). Covers Falcon-sensor hosts only; Falcon Spotlight is a cloud-managed zero-scan engine with no local vulnerability database file or public standalone database version endpoint.",
    how_to_fix: "Repair stale or reduced-functionality Falcon sensors, confirm Falcon Spotlight is licensed and actively evaluating hosts, grant Hosts: READ and Vulnerabilities: READ, configure max_evaluation_age_days on this test's Settings page, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads active Falcon hosts (last_seen, reduced_functionality_mode, internet_exposure, groups, tags) from GET /devices/combined/devices/v1 and bounded Falcon Spotlight vulnerability evaluations (open/reopened and newest closed records with host_info facet: updated_timestamp, created_timestamp, status, host_info) from GET /spotlight/combined/vulnerabilities/v1. Partial coverage: Falcon Spotlight is a cloud-managed zero-scan vulnerability engine with no local database file and no public standalone vulnerability-database version endpoint, covering Falcon-sensor hosts only.",
        passes_when: "Both host and Spotlight listings completed in full, required settings are configured, at least one active Falcon host and at least one Spotlight vulnerability record exist, every host has reduced_functionality_mode != yes and non-future last_seen within its cadence (internet_facing_max_seen_hours for internet-facing hosts, internal_max_seen_days for internal hosts, the stricter of the two when internet exposure is unknown), and the newest non-expired, non-future Spotlight updated_timestamp is within max_evaluation_age_days with zero unknown-status or far-future vulnerability records.",
        fails_when: "Required settings are configured, active hosts and Spotlight records exist, and any host that was read is in reduced_functionality_mode = yes or stale beyond its cadence, or the Spotlight records were read in full and their evaluations are older than max_evaluation_age_days while open or reopened vulnerabilities exist and no unknown-status or far-future records obscure freshness.",
        insufficient_when: "Hosts: READ or Vulnerabilities: READ is missing, Falcon Spotlight is unlicensed (HTTP 403), credentials are refused or expired (HTTP 401), HTTP 429 exceeded retries, pagination truncated, zero active hosts or zero open/closed Spotlight records were returned (making activation indistinguishable), required settings are unset, any host has missing/future last_seen, unknown/pending internet exposure while last seen between the two cadences, or unknown reduced_functionality_mode, or Spotlight evaluations contain unknown statuses, far-future timestamps, missing updated_timestamp, expired-only records, or stale evaluations with zero open vulnerabilities.",
        ..RuleVersion::BASE
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_spotlight,
};

fn normalize_names(names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Operator parameters resolved for [`PARAMETERS`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub max_evaluation_age_days: Option<u16>,
    pub internet_facing_max_seen_hours: Option<u32>,
    pub internal_max_seen_days: Option<u16>,
    pub internet_facing_host_groups: Option<Vec<String>>,
    pub internet_facing_host_tags: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            max_evaluation_age_days: settings
                .days(MAX_EVALUATION_AGE_DAYS.key)
                .filter(|&days| days >= 1),
            internet_facing_max_seen_hours: test_settings::parse_hours_setting(
                settings,
                INTERNET_FACING_MAX_SEEN_HOURS.key,
            ),
            internal_max_seen_days: settings
                .days(INTERNAL_MAX_SEEN_DAYS.key)
                .filter(|&days| days >= 1),
            internet_facing_host_groups: settings
                .names(INTERNET_FACING_HOST_GROUPS.key)
                .map(|names| normalize_names(&names)),
            internet_facing_host_tags: settings
                .names(INTERNET_FACING_HOST_TAGS.key)
                .map(|names| normalize_names(&names)),
        }
    }
}

/// Cadence tier applied to one Falcon host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostExposure {
    InternetFacing,
    Internal,
    Unknown,
}

impl HostExposure {
    fn as_label(self) -> &'static str {
        match self {
            Self::InternetFacing => "internet-facing",
            Self::Internal => "internal",
            Self::Unknown => "unknown",
        }
    }
}

/// Health and cadence standing of one Falcon host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStanding {
    Healthy,
    ReducedFunctionality,
    Stale,
    LastSeenUnknown,
    FutureLastSeen,
    ExposureUnknown,
    RfmUnknown,
    NotDecided,
}

/// Observed state of the CrowdStrike Falcon Spotlight vulnerability evaluation feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SpotlightApiStatus {
    Active,
    StaleEvaluations,
    StaleNoOpenVulnerabilities,
    TimestampUnknown,
    StatusUnknown,
    FutureTimestamps,
    NoRecords,
    NotDecided,
    Error { error: SourceError },
}

/// Per-host evaluation stored in the full database receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostEvaluation {
    pub device_id: String,
    pub hostname: Option<String>,
    pub platform_name: Option<String>,
    pub exposure: HostExposure,
    pub reduced_functionality_mode: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub standing: HostStanding,
    pub reason: String,
}

/// Full structured assessment stored in [`RuleReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub spotlight_api_status: SpotlightApiStatus,
    pub total_hosts: u32,
    pub healthy_hosts: u32,
    pub reduced_functionality_hosts: u32,
    pub stale_hosts: u32,
    pub undecided_hosts: u32,
    pub internet_facing_hosts: u32,
    pub internal_hosts: u32,
    #[serde(default)]
    pub unknown_exposure_hosts: u32,
    #[serde(default)]
    pub hosts_future_last_seen: u32,
    pub evaluated_vulnerabilities: u32,
    pub open_vulnerabilities: u32,
    #[serde(default)]
    pub unknown_status_vulnerabilities: u32,
    #[serde(default)]
    pub future_timestamp_vulnerabilities: u32,
    pub newest_updated_timestamp: Option<DateTime<Utc>>,
    pub newest_created_timestamp: Option<DateTime<Utc>>,
    pub hosts: Vec<HostEvaluation>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any fleet size while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub total_hosts: u32,
    pub rfm_hosts: u32,
    pub internet_facing_hosts_with_last_seen: u32,
    pub oldest_internet_facing_last_seen: Option<DateTime<Utc>>,
    pub internal_hosts_with_last_seen: u32,
    pub oldest_internal_last_seen: Option<DateTime<Utc>>,
    pub hosts_unknown_exposure: u32,
    pub oldest_unknown_exposure_last_seen: Option<DateTime<Utc>>,
    pub hosts_missing_last_seen: u32,
    pub hosts_future_last_seen: u32,
    pub hosts_unknown_rfm: u32,
    pub evaluated_vulnerabilities: u32,
    pub open_vulnerabilities: u32,
    pub unknown_status_vulnerabilities: u32,
    pub future_timestamp_vulnerabilities: u32,
    pub newest_updated_timestamp: Option<DateTime<Utc>>,
    pub newest_created_timestamp: Option<DateTime<Utc>>,
}

impl JudgedInputs {
    /// Checks structural consistency, forward clock-skew bounds, and overflow safety using checked
    /// arithmetic.
    pub fn consistent(&self, observed_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return self.total_hosts == 0
                && self.rfm_hosts == 0
                && self.internet_facing_hosts_with_last_seen == 0
                && self.oldest_internet_facing_last_seen.is_none()
                && self.internal_hosts_with_last_seen == 0
                && self.oldest_internal_last_seen.is_none()
                && self.hosts_unknown_exposure == 0
                && self.oldest_unknown_exposure_last_seen.is_none()
                && self.hosts_missing_last_seen == 0
                && self.hosts_future_last_seen == 0
                && self.hosts_unknown_rfm == 0
                && self.evaluated_vulnerabilities == 0
                && self.open_vulnerabilities == 0
                && self.unknown_status_vulnerabilities == 0
                && self.future_timestamp_vulnerabilities == 0
                && self.newest_updated_timestamp.is_none()
                && self.newest_created_timestamp.is_none();
        }
        if (self.internet_facing_hosts_with_last_seen > 0)
            != self.oldest_internet_facing_last_seen.is_some()
        {
            return false;
        }
        if (self.internal_hosts_with_last_seen > 0) != self.oldest_internal_last_seen.is_some() {
            return false;
        }
        if (self.hosts_unknown_exposure > 0) != self.oldest_unknown_exposure_last_seen.is_some() {
            return false;
        }
        let Some(non_rfm_hosts) = self
            .internet_facing_hosts_with_last_seen
            .checked_add(self.internal_hosts_with_last_seen)
            .and_then(|count| count.checked_add(self.hosts_unknown_exposure))
            .and_then(|count| count.checked_add(self.hosts_missing_last_seen))
            .and_then(|count| count.checked_add(self.hosts_future_last_seen))
        else {
            return false;
        };
        if self.hosts_unknown_rfm > non_rfm_hosts {
            return false;
        }
        if non_rfm_hosts.checked_add(self.rfm_hosts) != Some(self.total_hosts) {
            return false;
        }
        let Some(open_and_unknown) = self
            .open_vulnerabilities
            .checked_add(self.unknown_status_vulnerabilities)
        else {
            return false;
        };
        if open_and_unknown > self.evaluated_vulnerabilities {
            return false;
        }
        if self.evaluated_vulnerabilities == 0
            && (self.newest_updated_timestamp.is_some()
                || self.newest_created_timestamp.is_some()
                || self.future_timestamp_vulnerabilities > 0)
        {
            return false;
        }
        let max_allowed = observed_at + MAX_CLOCK_SKEW;
        if [
            self.oldest_internet_facing_last_seen,
            self.oldest_internal_last_seen,
            self.oldest_unknown_exposure_last_seen,
            self.newest_updated_timestamp,
            self.newest_created_timestamp,
        ]
        .into_iter()
        .flatten()
        .any(|ts| ts > max_allowed)
        {
            return false;
        }
        true
    }

    /// Recomputes the contract outcome from the compact judged inputs and recorded settings.
    pub fn outcome(
        &self,
        parameters: &Parameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.consistent(observed_at) {
            return None;
        }
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(eval_days) = parameters.max_evaluation_age_days else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let Some(internet_hours) = parameters.internet_facing_max_seen_hours else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let Some(internal_days) = parameters.internal_max_seen_days else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        if eval_days == 0 || internet_hours == 0 || internal_days == 0 {
            return None;
        }
        let eval_window = Duration::try_days(i64::from(eval_days))?;
        let internet_window = Duration::try_hours(i64::from(internet_hours))?;
        let internal_window = Duration::try_days(i64::from(internal_days))?;

        if self.total_hosts == 0 || self.evaluated_vulnerabilities == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }

        let internet_stale = self
            .oldest_internet_facing_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > internet_window);
        let internal_stale = self
            .oldest_internal_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > internal_window);
        let max_host_window = internet_window.max(internal_window);
        let unknown_exposure_stale = self
            .oldest_unknown_exposure_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > max_host_window);
        let host_failed =
            self.rfm_hosts > 0 || internet_stale || internal_stale || unknown_exposure_stale;
        // A host seen within the stricter window meets both, whichever kind it is.
        let min_host_window = internet_window.min(internal_window);
        let unknown_exposure_undecided = self
            .oldest_unknown_exposure_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > min_host_window);
        let host_undecided = unknown_exposure_undecided
            || self.hosts_missing_last_seen > 0
            || self.hosts_future_last_seen > 0
            || self.hosts_unknown_rfm > 0;

        let (spotlight_failed, spotlight_undecided) = match self.newest_updated_timestamp {
            None => (false, true),
            Some(newest) if observed_at - newest <= eval_window => (
                false,
                self.unknown_status_vulnerabilities > 0
                    || self.future_timestamp_vulnerabilities > 0,
            ),
            Some(_)
                if self.future_timestamp_vulnerabilities > 0
                    || self.unknown_status_vulnerabilities > 0 =>
            {
                (false, true)
            }
            Some(_) if self.open_vulnerabilities > 0 => (true, false),
            Some(_) => (false, true),
        };

        Some(if host_failed || spotlight_failed {
            ContractOutcome::Failed
        } else if host_undecided || spotlight_undecided {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

/// Stored per-rule receipt inside [`super::rules::Receipt`].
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

    /// Replays using the parameters recorded on the receipt, returning `None` if `rule_version` is
    /// not recognized by this release.
    pub fn replay_recorded(&self, inputs: &Inputs) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(inputs, &self.parameters).outcome)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RfmState {
    Yes,
    No,
    Unknown,
}

fn classify_rfm(value: Option<&str>) -> RfmState {
    match value.map(str::trim) {
        Some(raw) if raw.eq_ignore_ascii_case("yes") => RfmState::Yes,
        Some(raw) if raw.eq_ignore_ascii_case("no") => RfmState::No,
        _ => RfmState::Unknown,
    }
}

fn spotlight_exposure_maps(
    host_exposures: &[SpotlightHostExposure],
) -> (
    BTreeMap<String, SpotlightExposureClaim>,
    BTreeMap<String, SpotlightExposureClaim>,
) {
    let mut by_aid: BTreeMap<String, SpotlightExposureClaim> = BTreeMap::new();
    let mut by_hostname: BTreeMap<String, SpotlightExposureClaim> = BTreeMap::new();
    for entry in host_exposures {
        let Some(claim) = entry.internet_exposure else {
            continue;
        };
        if let Some(aid) = entry
            .aid
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
        {
            by_aid
                .entry(aid)
                .and_modify(|existing| *existing = SpotlightExposureClaim::merge(*existing, claim))
                .or_insert(claim);
        } else if let Some(hostname) = entry
            .hostname
            .as_deref()
            .and_then(device_roster::normalize_hostname)
        {
            by_hostname
                .entry(hostname)
                .and_modify(|existing| *existing = SpotlightExposureClaim::merge(*existing, claim))
                .or_insert(claim);
        }
    }
    (by_aid, by_hostname)
}

fn merge_optional_claim(
    a: Option<SpotlightExposureClaim>,
    b: Option<SpotlightExposureClaim>,
) -> Option<SpotlightExposureClaim> {
    match (a, b) {
        (Some(x), Some(y)) => Some(SpotlightExposureClaim::merge(x, y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn host_exposure(
    host: &Host,
    configured_groups: &BTreeSet<String>,
    configured_tags: &BTreeSet<String>,
    exposure_by_aid: &BTreeMap<String, SpotlightExposureClaim>,
    exposure_by_hostname: &BTreeMap<String, SpotlightExposureClaim>,
) -> HostExposure {
    let group_match = host
        .groups
        .iter()
        .any(|group| configured_groups.contains(&group.trim().to_ascii_lowercase()));
    let tag_match = host
        .tags
        .iter()
        .any(|tag| configured_tags.contains(&tag.trim().to_ascii_lowercase()));
    if group_match || tag_match {
        return HostExposure::InternetFacing;
    }

    let host_claim = SpotlightExposureClaim::parse(host.internet_exposure.as_deref());
    let aid_claim = exposure_by_aid
        .get(&host.device_id.trim().to_ascii_lowercase())
        .copied();
    let hostname_claim = host
        .hostname
        .as_deref()
        .and_then(device_roster::normalize_hostname)
        .and_then(|hostname| exposure_by_hostname.get(&hostname).copied());

    match merge_optional_claim(host_claim, merge_optional_claim(aid_claim, hostname_claim)) {
        Some(SpotlightExposureClaim::Yes) => HostExposure::InternetFacing,
        Some(SpotlightExposureClaim::No) => HostExposure::Internal,
        Some(SpotlightExposureClaim::Pending | SpotlightExposureClaim::Unknown) | None => {
            HostExposure::Unknown
        }
    }
}

fn missing_parameters_for(parameters: &Parameters) -> Vec<String> {
    let mut missing = Vec::new();
    if parameters.max_evaluation_age_days.is_none() {
        missing.push(MAX_EVALUATION_AGE_PARAMETER.to_owned());
    }
    if parameters.internet_facing_max_seen_hours.is_none() {
        missing.push(INTERNET_FACING_MAX_SEEN_PARAMETER.to_owned());
    }
    if parameters.internal_max_seen_days.is_none() {
        missing.push(INTERNAL_MAX_SEEN_PARAMETER.to_owned());
    }
    missing
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|name| match name.as_str() {
            MAX_EVALUATION_AGE_PARAMETER => Some(MAX_EVALUATION_AGE_DAYS.key),
            INTERNET_FACING_MAX_SEEN_PARAMETER => Some(INTERNET_FACING_MAX_SEEN_HOURS.key),
            INTERNAL_MAX_SEEN_PARAMETER => Some(INTERNAL_MAX_SEEN_DAYS.key),
            _ => None,
        })
        .collect()
}

fn evaluate(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    if inputs.hosts_error.is_some() || inputs.spotlight_vulnerabilities_error.is_some() {
        let observed_any = !inputs.hosts.is_empty() || inputs.has_spotlight_records();
        let mut coverage = Coverage::complete();
        if let Some(error) = inputs.hosts_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if let Some(error) = inputs.spotlight_vulnerabilities_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        // A host that was read and fails is a failure whatever was not read. How old the newest
        // evaluation is, only all Spotlight records can say.
        let (read, judged) = evaluate_read(inputs, parameters);
        let failing_host = read.reduced_functionality_hosts > 0 || read.stale_hosts > 0;
        if read.outcome == Outcome::Failed
            && (failing_host || inputs.spotlight_vulnerabilities_error.is_none())
        {
            return (
                Assessment {
                    coverage: coverage.state(),
                    coverage_reasons: coverage.reasons().to_vec(),
                    spotlight_api_status: inputs
                        .spotlight_vulnerabilities_error
                        .map_or(read.spotlight_api_status, |error| {
                            SpotlightApiStatus::Error { error }
                        }),
                    ..read
                },
                judged,
            );
        }
        let spotlight_api_status = match inputs.spotlight_vulnerabilities_error {
            Some(error) => SpotlightApiStatus::Error { error },
            None if !inputs.has_spotlight_records() => SpotlightApiStatus::NoRecords,
            None => SpotlightApiStatus::NotDecided,
        };
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters: Vec::new(),
                spotlight_api_status,
                total_hosts: 0,
                healthy_hosts: 0,
                reduced_functionality_hosts: 0,
                stale_hosts: 0,
                undecided_hosts: 0,
                internet_facing_hosts: 0,
                internal_hosts: 0,
                unknown_exposure_hosts: 0,
                hosts_future_last_seen: 0,
                evaluated_vulnerabilities: 0,
                open_vulnerabilities: 0,
                unknown_status_vulnerabilities: 0,
                future_timestamp_vulnerabilities: 0,
                newest_updated_timestamp: None,
                newest_created_timestamp: None,
                hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }
    evaluate_read(inputs, parameters)
}

/// Judges the hosts and Spotlight records that were read.
fn evaluate_read(inputs: &Inputs, parameters: &Parameters) -> (Assessment, JudgedInputs) {
    let skew_limit = inputs.observed_at + MAX_CLOCK_SKEW;
    let hosts = latest_by_id(&inputs.hosts, |host| host.device_id.trim());
    let mut overflow = false;

    let summary = match inputs.spotlight_summary.as_ref() {
        Some(stored) => {
            let mut validated = stored.clone();
            let mut saw_future_summary_ts = false;
            if validated
                .newest_updated_timestamp
                .is_some_and(|ts| ts > skew_limit)
            {
                validated.newest_updated_timestamp = None;
                saw_future_summary_ts = true;
            }
            if validated
                .newest_created_timestamp
                .is_some_and(|ts| ts > skew_limit)
            {
                validated.newest_created_timestamp = None;
                saw_future_summary_ts = true;
            }
            if saw_future_summary_ts
                && validated.evaluated_records > 0
                && !checked_inc(&mut validated.future_timestamp_records)
            {
                overflow = true;
            }
            validated
        }
        None => match summarize_spotlight(&inputs.spotlight_vulnerabilities, inputs.observed_at) {
            Some(summarized) => summarized,
            None => {
                overflow = true;
                SpotlightSummary::default()
            }
        },
    };

    let configured_groups: BTreeSet<String> = parameters
        .internet_facing_host_groups
        .as_deref()
        .map(normalize_names)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let configured_tags: BTreeSet<String> = parameters
        .internet_facing_host_tags
        .as_deref()
        .map(normalize_names)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let (exposure_by_aid, exposure_by_hostname) = spotlight_exposure_maps(&summary.host_exposures);

    let eval_window = parameters
        .max_evaluation_age_days
        .filter(|&days| days >= 1)
        .and_then(|days| Duration::try_days(i64::from(days)));
    let internet_window = parameters
        .internet_facing_max_seen_hours
        .filter(|&hours| hours >= 1)
        .and_then(|hours| Duration::try_hours(i64::from(hours)));
    let internal_window = parameters
        .internal_max_seen_days
        .filter(|&days| days >= 1)
        .and_then(|days| Duration::try_days(i64::from(days)));

    let mut judged = JudgedInputs {
        judged: true,
        evaluated_vulnerabilities: summary.evaluated_records,
        open_vulnerabilities: summary.open_records,
        unknown_status_vulnerabilities: summary.unknown_status_records,
        future_timestamp_vulnerabilities: summary.future_timestamp_records,
        newest_updated_timestamp: summary.newest_updated_timestamp,
        newest_created_timestamp: summary.newest_created_timestamp,
        ..JudgedInputs::default()
    };

    let mut host_evaluations = Vec::with_capacity(hosts.len());
    let mut healthy_hosts = 0u32;
    let mut reduced_functionality_hosts = 0u32;
    let mut stale_hosts = 0u32;
    let mut undecided_hosts = 0u32;
    let mut internet_facing_hosts = 0u32;
    let mut internal_hosts = 0u32;
    let mut unknown_exposure_hosts = 0u32;

    // A host seen within this window meets the cadence whether or not it faces the internet.
    let stricter_window = internet_window.zip(internal_window).map(|(a, b)| a.min(b));
    for host in &hosts {
        if overflow {
            break;
        }
        if !checked_inc(&mut judged.total_hosts) {
            overflow = true;
            break;
        }
        let exposure = host_exposure(
            host,
            &configured_groups,
            &configured_tags,
            &exposure_by_aid,
            &exposure_by_hostname,
        );
        let exposure_counter = match exposure {
            HostExposure::InternetFacing => &mut internet_facing_hosts,
            HostExposure::Internal => &mut internal_hosts,
            HostExposure::Unknown => &mut unknown_exposure_hosts,
        };
        if !checked_inc(exposure_counter) {
            overflow = true;
            break;
        }
        let (window, window_label) = match exposure {
            HostExposure::InternetFacing => (
                internet_window,
                parameters.internet_facing_max_seen_hours.map_or_else(
                    || INTERNET_FACING_MAX_SEEN_PARAMETER.to_owned(),
                    |hours| format!("{hours} hours"),
                ),
            ),
            HostExposure::Internal => (
                internal_window,
                parameters.internal_max_seen_days.map_or_else(
                    || INTERNAL_MAX_SEEN_PARAMETER.to_owned(),
                    |days| format!("{days} days"),
                ),
            ),
            HostExposure::Unknown => (
                internet_window.zip(internal_window).map(|(a, b)| a.max(b)),
                match (
                    parameters.internet_facing_max_seen_hours,
                    parameters.internal_max_seen_days,
                ) {
                    (Some(hours), Some(days)) => {
                        format!("internet-facing ({hours} hours) / internal ({days} days)")
                    }
                    (None, _) => INTERNET_FACING_MAX_SEEN_PARAMETER.to_owned(),
                    (_, None) => INTERNAL_MAX_SEEN_PARAMETER.to_owned(),
                },
            ),
        };
        let rfm = classify_rfm(host.reduced_functionality_mode.as_deref());
        let (standing, reason) = match rfm {
            RfmState::Yes => {
                if !checked_inc(&mut judged.rfm_hosts)
                    || !checked_inc(&mut reduced_functionality_hosts)
                {
                    overflow = true;
                    break;
                }
                let cadence_note = match (host.last_seen, window) {
                    (Some(last_seen), _) if last_seen > skew_limit => {
                        " Host last_seen is also in the future beyond clock-skew tolerance."
                            .to_owned()
                    }
                    (Some(last_seen), Some(limit)) if inputs.observed_at - last_seen > limit => {
                        format!(
                            " Host last_seen is also older than the {} cadence ({window_label}).",
                            exposure.as_label()
                        )
                    }
                    (None, _) => " Host last_seen is also missing.".to_owned(),
                    _ => String::new(),
                };
                (
                    HostStanding::ReducedFunctionality,
                    format!("Falcon sensor is in reduced functionality mode (yes).{cadence_note}"),
                )
            }
            RfmState::No | RfmState::Unknown => {
                if rfm == RfmState::Unknown && !checked_inc(&mut judged.hosts_unknown_rfm) {
                    overflow = true;
                    break;
                }
                match host.last_seen {
                    Some(last_seen) if last_seen > skew_limit => {
                        if !checked_inc(&mut judged.hosts_future_last_seen)
                            || !checked_inc(&mut undecided_hosts)
                        {
                            overflow = true;
                            break;
                        }
                        (
                            HostStanding::FutureLastSeen,
                            "Host last_seen timestamp exceeds the forward clock-skew tolerance and cannot be trusted."
                                .to_owned(),
                        )
                    }
                    Some(last_seen) => {
                        match exposure {
                            HostExposure::InternetFacing => {
                                if !checked_inc(&mut judged.internet_facing_hosts_with_last_seen) {
                                    overflow = true;
                                    break;
                                }
                                judged.oldest_internet_facing_last_seen = Some(
                                    judged
                                        .oldest_internet_facing_last_seen
                                        .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                );
                            }
                            HostExposure::Internal => {
                                if !checked_inc(&mut judged.internal_hosts_with_last_seen) {
                                    overflow = true;
                                    break;
                                }
                                judged.oldest_internal_last_seen = Some(
                                    judged
                                        .oldest_internal_last_seen
                                        .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                );
                            }
                            HostExposure::Unknown => {
                                if !checked_inc(&mut judged.hosts_unknown_exposure) {
                                    overflow = true;
                                    break;
                                }
                                judged.oldest_unknown_exposure_last_seen = Some(
                                    judged
                                        .oldest_unknown_exposure_last_seen
                                        .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                );
                            }
                        }
                        match window {
                            Some(limit) if inputs.observed_at - last_seen > limit => {
                                if !checked_inc(&mut stale_hosts) {
                                    overflow = true;
                                    break;
                                }
                                (
                                    HostStanding::Stale,
                                    format!(
                                        "Host last_seen exceeds the {} cadence of {window_label}.",
                                        exposure.as_label()
                                    ),
                                )
                            }
                            Some(_)
                                if exposure == HostExposure::Unknown
                                    && stricter_window.is_none_or(|limit| {
                                        inputs.observed_at - last_seen > limit
                                    }) =>
                            {
                                if !checked_inc(&mut undecided_hosts) {
                                    overflow = true;
                                    break;
                                }
                                (
                                    HostStanding::ExposureUnknown,
                                    "Host internet exposure is not stated, pending or unrecognized, and the host was last seen too long ago for an internet-facing one, so its cadence cannot be judged."
                                        .to_owned(),
                                )
                            }
                            Some(_) if rfm == RfmState::Unknown => {
                                if !checked_inc(&mut undecided_hosts) {
                                    overflow = true;
                                    break;
                                }
                                (
                                    HostStanding::RfmUnknown,
                                    "Host reduced_functionality_mode is missing or unrecognized, so sensor health is undecided."
                                        .to_owned(),
                                )
                            }
                            Some(_) => {
                                if !checked_inc(&mut healthy_hosts) {
                                    overflow = true;
                                    break;
                                }
                                (
                                    HostStanding::Healthy,
                                    format!(
                                        "Sensor is healthy (reduced_functionality_mode = no) and reporting within the {} cadence of {window_label}.",
                                        exposure.as_label()
                                    ),
                                )
                            }
                            None => {
                                if !checked_inc(&mut undecided_hosts) {
                                    overflow = true;
                                    break;
                                }
                                (
                                    HostStanding::NotDecided,
                                    format!(
                                        "Host cadence parameter ({window_label}) is not set, so staleness cannot be judged."
                                    ),
                                )
                            }
                        }
                    }
                    None => {
                        if !checked_inc(&mut judged.hosts_missing_last_seen)
                            || !checked_inc(&mut undecided_hosts)
                        {
                            overflow = true;
                            break;
                        }
                        (
                            HostStanding::LastSeenUnknown,
                            "Host last_seen timestamp is missing or unparseable, so cadence cannot be judged."
                                .to_owned(),
                        )
                    }
                }
            }
        };
        host_evaluations.push(HostEvaluation {
            device_id: host.device_id.trim().to_owned(),
            hostname: host.hostname.clone(),
            platform_name: host.platform_name.clone(),
            exposure,
            reduced_functionality_mode: host.reduced_functionality_mode.clone(),
            last_seen: host.last_seen,
            standing,
            reason,
        });
    }

    if overflow {
        let coverage = Coverage::interrupted(true, CoverageReason::SourceUnavailable);
        return (
            Assessment {
                outcome: Outcome::InsufficientEvidence,
                coverage: coverage.state(),
                coverage_reasons: coverage.reasons().to_vec(),
                missing_parameters: Vec::new(),
                spotlight_api_status: SpotlightApiStatus::NotDecided,
                total_hosts: 0,
                healthy_hosts: 0,
                reduced_functionality_hosts: 0,
                stale_hosts: 0,
                undecided_hosts: 0,
                internet_facing_hosts: 0,
                internal_hosts: 0,
                unknown_exposure_hosts: 0,
                hosts_future_last_seen: 0,
                evaluated_vulnerabilities: 0,
                open_vulnerabilities: 0,
                unknown_status_vulnerabilities: 0,
                future_timestamp_vulnerabilities: 0,
                newest_updated_timestamp: None,
                newest_created_timestamp: None,
                hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }

    host_evaluations.sort_by(|a, b| (&a.device_id, &a.hostname).cmp(&(&b.device_id, &b.hostname)));

    let missing_parameters = missing_parameters_for(parameters);
    let spotlight_api_status = if judged.evaluated_vulnerabilities == 0 {
        SpotlightApiStatus::NoRecords
    } else if let Some(window) = eval_window {
        match judged.newest_updated_timestamp {
            None if judged.future_timestamp_vulnerabilities > 0 => {
                SpotlightApiStatus::FutureTimestamps
            }
            None if judged.unknown_status_vulnerabilities > 0 => SpotlightApiStatus::StatusUnknown,
            None => SpotlightApiStatus::TimestampUnknown,
            Some(newest) if inputs.observed_at - newest <= window => {
                if judged.unknown_status_vulnerabilities > 0 {
                    SpotlightApiStatus::StatusUnknown
                } else if judged.future_timestamp_vulnerabilities > 0 {
                    SpotlightApiStatus::FutureTimestamps
                } else {
                    SpotlightApiStatus::Active
                }
            }
            Some(_) if judged.future_timestamp_vulnerabilities > 0 => {
                SpotlightApiStatus::FutureTimestamps
            }
            Some(_) if judged.unknown_status_vulnerabilities > 0 => {
                SpotlightApiStatus::StatusUnknown
            }
            Some(_) if judged.open_vulnerabilities > 0 => SpotlightApiStatus::StaleEvaluations,
            Some(_) => SpotlightApiStatus::StaleNoOpenVulnerabilities,
        }
    } else {
        SpotlightApiStatus::NotDecided
    };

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
            spotlight_api_status,
            total_hosts: judged.total_hosts,
            healthy_hosts,
            reduced_functionality_hosts,
            stale_hosts,
            undecided_hosts,
            internet_facing_hosts,
            internal_hosts,
            unknown_exposure_hosts,
            hosts_future_last_seen: judged.hosts_future_last_seen,
            evaluated_vulnerabilities: judged.evaluated_vulnerabilities,
            open_vulnerabilities: judged.open_vulnerabilities,
            unknown_status_vulnerabilities: judged.unknown_status_vulnerabilities,
            future_timestamp_vulnerabilities: judged.future_timestamp_vulnerabilities,
            newest_updated_timestamp: judged.newest_updated_timestamp,
            newest_created_timestamp: judged.newest_created_timestamp,
            hosts: host_evaluations,
        },
        judged,
    )
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    assess_parameters(inputs, &Parameters::from_settings(settings))
}

/// Evaluates `inputs` under already-extracted [`Parameters`].
pub fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_spotlight(judged: &Judged<'_>) -> Option<ContractOutcome> {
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

fn spotlight_status_summary(assessment: &Assessment, inputs: &Inputs) -> String {
    if let Some(error) = inputs.spotlight_vulnerabilities_error {
        return source_error_detail(
            error,
            SPOTLIGHT_ENDPOINT,
            VULNERABILITIES_SCOPE,
            "Spotlight vulnerabilities",
        );
    }
    let newest_updated = format_when(assessment.newest_updated_timestamp, "never");
    let newest_created = format_when(assessment.newest_created_timestamp, "never");
    match assessment.spotlight_api_status {
        SpotlightApiStatus::Active => format!(
            "Spotlight API active: {} evaluated vulnerability records ({} open/reopened); newest updated {newest_updated}; newest created {newest_created}.",
            assessment.evaluated_vulnerabilities, assessment.open_vulnerabilities,
        ),
        SpotlightApiStatus::StaleEvaluations => format!(
            "Spotlight evaluations are stale while {} open/reopened vulnerabilities exist ({} evaluated total); newest updated {newest_updated}; newest created {newest_created}.",
            assessment.open_vulnerabilities, assessment.evaluated_vulnerabilities,
        ),
        SpotlightApiStatus::StaleNoOpenVulnerabilities => format!(
            "Spotlight evaluations are older than the configured window with 0 open/reopened vulnerabilities ({} historical records total); newest updated {newest_updated}; newest created {newest_created}. Scanner currency cannot be confirmed.",
            assessment.evaluated_vulnerabilities,
        ),
        SpotlightApiStatus::TimestampUnknown => format!(
            "Spotlight API returned {} vulnerability records ({} open/reopened), but none carried a usable non-expired updated_timestamp (newest created {newest_created}), so evaluation freshness cannot be judged.",
            assessment.evaluated_vulnerabilities, assessment.open_vulnerabilities,
        ),
        SpotlightApiStatus::StatusUnknown => format!(
            "Spotlight API returned {} vulnerability records including {} with missing or unrecognized status ({} open/reopened; newest updated {newest_updated}; newest created {newest_created}), so evaluation freshness cannot be judged.",
            assessment.evaluated_vulnerabilities,
            assessment.unknown_status_vulnerabilities,
            assessment.open_vulnerabilities,
        ),
        SpotlightApiStatus::FutureTimestamps => format!(
            "Spotlight API returned {} vulnerability records including {} with future timestamps beyond clock-skew tolerance ({} open/reopened; newest valid updated {newest_updated}; newest valid created {newest_created}), so evaluation freshness cannot be judged.",
            assessment.evaluated_vulnerabilities,
            assessment.future_timestamp_vulnerabilities,
            assessment.open_vulnerabilities,
        ),
        SpotlightApiStatus::NoRecords => format!(
            "Spotlight API returned 0 historical or open vulnerability records (newest updated {newest_updated}; newest created {newest_created}); Spotlight module activation cannot be distinguished.",
        ),
        SpotlightApiStatus::NotDecided => format!(
            "Spotlight API returned {} evaluated vulnerability records ({} open/reopened); newest updated {newest_updated}; newest created {newest_created}. Waiting for required test settings.",
            assessment.evaluated_vulnerabilities, assessment.open_vulnerabilities,
        ),
        SpotlightApiStatus::Error { error } => source_error_detail(
            error,
            SPOTLIGHT_ENDPOINT,
            VULNERABILITIES_SCOPE,
            "Spotlight vulnerabilities",
        ),
    }
}

fn host_observation(host: &HostEvaluation, observed_at: DateTime<Utc>) -> Observation {
    let label_id = host
        .hostname
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(&host.device_id);
    Observation {
        key: format!("host-{}", host.device_id),
        label: format!("Host {label_id}"),
        detail: format!(
            "Device {}; platform {}; exposure {}; reduced_functionality_mode {}; last seen {}. {}",
            host.device_id,
            host.platform_name.as_deref().unwrap_or("unknown"),
            host.exposure.as_label(),
            host.reduced_functionality_mode
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("unknown"),
            format_when(host.last_seen, "never"),
            host.reason,
        ),
        source: format!("{SOURCE}, host {}", host.device_id),
        observed_at,
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs (including errors and zero-record runs) and binary-searching
/// listed host observations to guarantee the export fits within `portable::MAX_BYTES` (64 KiB).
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

    let incomplete =
        inputs.hosts_error.is_some() || inputs.spotlight_vulnerabilities_error.is_some();
    let undecided = incomplete && assessment.outcome != Outcome::Failed;
    let hosts_error = inputs
        .hosts_error
        .map(|error| source_error_detail(error, HOSTS_ENDPOINT, HOSTS_SCOPE, "hosts"));
    let hosts_summary = if let Some(detail) = hosts_error.clone().filter(|_| undecided) {
        detail
    } else if assessment.total_hosts == 0 {
        "No active CrowdStrike Falcon hosts were returned by GET /devices/combined/devices/v1, so scanner coverage cannot be confirmed."
            .to_owned()
    } else {
        format!(
            "{} active Falcon hosts ({} internet-facing, {} internal, {} unknown exposure): {} healthy, {} reduced functionality mode, {} stale beyond cadence, {} undecided.",
            assessment.total_hosts,
            assessment.internet_facing_hosts,
            assessment.internal_hosts,
            assessment.unknown_exposure_hosts,
            assessment.healthy_hosts,
            assessment.reduced_functionality_hosts,
            assessment.stale_hosts,
            assessment.undecided_hosts,
        )
    };

    let mut facts = vec![
        Observation {
            key: "hosts-summary".to_owned(),
            label: "Active Falcon hosts".to_owned(),
            detail: hosts_summary,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "spotlight-summary".to_owned(),
            label: "Falcon Spotlight vulnerability scanner".to_owned(),
            detail: spotlight_status_summary(assessment, inputs),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "partial-coverage".to_owned(),
            label: "Coverage scope".to_owned(),
            detail: PARTIAL_COVERAGE_NOTE.to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];

    if let Some(detail) = hosts_error.filter(|_| !undecided) {
        facts.push(rule_support::incomplete_reading(detail, finished_at));
    }
    if inputs.hosts_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: format!("scope-{HOSTS_SCOPE}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused {HOSTS_ENDPOINT}; grant the API client the {HOSTS_SCOPE} scope."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    if inputs.spotlight_vulnerabilities_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: format!("scope-{VULNERABILITIES_SCOPE}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused {SPOTLIGHT_ENDPOINT}; grant the API client the {VULNERABILITIES_SCOPE} scope and confirm Falcon Spotlight is licensed."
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

    let mut listed: Vec<&HostEvaluation> = assessment.hosts.iter().collect();
    listed.sort_by_key(|host| {
        let priority = match host.standing {
            HostStanding::ReducedFunctionality | HostStanding::Stale => 0,
            HostStanding::LastSeenUnknown
            | HostStanding::FutureLastSeen
            | HostStanding::ExposureUnknown
            | HostStanding::RfmUnknown
            | HostStanding::NotDecided => 1,
            HostStanding::Healthy => 2,
        };
        (priority, host.device_id.as_str())
    });

    let description = if undecided {
        "CrowdStrike Falcon Spotlight active vulnerability scanner status could not be judged because host or Spotlight collection was incomplete."
            .to_owned()
    } else {
        format!(
            "CrowdStrike Falcon Spotlight active vulnerability scanner status across {} Falcon hosts and {} evaluated vulnerabilities.",
            assessment.total_hosts, assessment.evaluated_vulnerabilities,
        )
    };

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|host| host_observation(host, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "hosts-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more hosts are counted above and not listed here; the run's receipt holds each of them.",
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
                    requested_scope: vec![
                        "hosts".to_owned(),
                        "spotlight_vulnerabilities".to_owned(),
                    ],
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
        assessment.spotlight_api_status == SpotlightApiStatus::Active
            && assessment
                .hosts
                .iter()
                .all(|host| host.standing != HostStanding::ExposureUnknown)
            && judged_inputs.hosts_missing_last_seen == 0
            && judged_inputs.hosts_future_last_seen == 0
            && judged_inputs.hosts_unknown_rfm == 0
            && assessment.unknown_status_vulnerabilities == 0
            && assessment.future_timestamp_vulnerabilities == 0,
        assessment
            .hosts
            .iter()
            .filter(|h| {
                matches!(
                    h.standing,
                    HostStanding::ReducedFunctionality | HostStanding::Stale
                )
            })
            .map(|h| (("host", h.device_id.as_str()), h.hostname.as_deref())),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration as StdDuration;

    use open_compliance_google_workspace::portable::digest;
    use serde_json::{Value, json};

    use super::*;
    use crate::{connector_contract::portable, crowdstrike_falcon::test_support::CapturedLogs};
    use crate::{
        crowdstrike_falcon::{
            Config,
            client::{ClientSecret, SPOTLIGHT_PAGE_LIMIT},
            deadline, observe_all,
            rules::RuleSettings,
            test_support::{
                ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page,
                after_page, hosts_page, secret_file, spotlight_vulnerabilities_path,
            },
        },
        test_settings::Value as SettingValue,
    };

    const WORKSPACE: &str = "workspace-spotlight-test";
    const FAST_BACKOFF: StdDuration = StdDuration::from_millis(1);

    fn settings_with(
        max_eval_days: Option<u16>,
        internet_hours: Option<u32>,
        internal_days: Option<u16>,
        groups: Option<Vec<&str>>,
        tags: Option<Vec<&str>>,
    ) -> Settings {
        let mut settings = Settings::defaults(PARAMETERS.parameters);
        if let Some(days) = max_eval_days {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MAX_EVALUATION_AGE_DAYS.key,
                SettingValue::Days { days },
            );
        }
        if let Some(hours) = internet_hours {
            settings = settings.with_for(
                PARAMETERS.parameters,
                INTERNET_FACING_MAX_SEEN_HOURS.key,
                SettingValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        if let Some(days) = internal_days {
            settings = settings.with_for(
                PARAMETERS.parameters,
                INTERNAL_MAX_SEEN_DAYS.key,
                SettingValue::Days { days },
            );
        }
        if let Some(groups) = groups {
            settings = settings.with_for(
                PARAMETERS.parameters,
                INTERNET_FACING_HOST_GROUPS.key,
                SettingValue::Names {
                    names: groups.into_iter().map(str::to_owned).collect(),
                },
            );
        }
        if let Some(tags) = tags {
            settings = settings.with_for(
                PARAMETERS.parameters,
                INTERNET_FACING_HOST_TAGS.key,
                SettingValue::Names {
                    names: tags.into_iter().map(str::to_owned).collect(),
                },
            );
        }
        settings
    }

    fn rule_settings(spotlight: Settings) -> RuleSettings {
        RuleSettings {
            spotlight_scanner_active: spotlight,
            ..RuleSettings::defaults()
        }
    }

    fn host_json(
        device_id: &str,
        hostname: &str,
        last_seen: Option<DateTime<Utc>>,
        rfm: Option<&str>,
        groups: &[&str],
        tags: &[&str],
    ) -> Value {
        json!({
            "device_id": device_id,
            "serial_number": format!("SN-{device_id}"),
            "hostname": hostname,
            "platform_name": "Linux",
            "os_version": "Ubuntu 24.04",
            "agent_version": "7.20.0",
            "last_seen": last_seen.map(|dt| dt.to_rfc3339()),
            "status": "normal",
            "reduced_functionality_mode": rfm,
            "product_type_desc": "Server",
            "groups": groups,
            "tags": tags,
        })
    }

    fn vuln_json(
        id: &str,
        aid: Option<&str>,
        status: &str,
        created: Option<DateTime<Utc>>,
        updated: Option<DateTime<Utc>>,
        cve_id: &str,
        internet_exposure: Option<&str>,
    ) -> Value {
        json!({
            "id": id,
            "aid": aid,
            "status": status,
            "created_timestamp": created.map(|dt| dt.to_rfc3339()),
            "updated_timestamp": updated.map(|dt| dt.to_rfc3339()),
            "cve": {
                "id": cve_id,
                "severity": "HIGH",
            },
            "host_info": {
                "hostname": aid.map(|id| format!("{id}.example")),
                "platform": "Linux",
                "internet_exposure": internet_exposure,
            },
        })
    }

    fn verify_portable_result(
        inputs: &Inputs,
        settings: &Settings,
        started_at: DateTime<Utc>,
    ) -> (Assessment, CheckResult, portable::Bundle) {
        let receipt = RuleReceipt::new(inputs, settings);
        assert_eq!(
            receipt.replay_recorded(inputs),
            Some(receipt.assessment.outcome)
        );
        let check = result(
            WORKSPACE,
            "https://api.crowdstrike.com",
            "CrowdStrike Falcon (us-1)",
            inputs,
            &receipt.assessment,
            settings,
            started_at,
        );
        assert!(portable::fits(WORKSPACE, &check));
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified = portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE])
            .expect("portable replay should succeed");
        assert_eq!(verified.outcome, check.outcome());
        (receipt.assessment, check, bundle)
    }

    #[tokio::test]
    async fn no_secrets_appear_in_logs_receipt_or_spotlight_portable_record() {
        let (captured, _guard) = CapturedLogs::start();

        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host_json(
                    "aid-1",
                    "host-1.example",
                    Some(now - Duration::hours(1)),
                    Some("no"),
                    &[],
                    &[],
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-1",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(1)),
                    "CVE-2026-9999",
                    Some("No"),
                )],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );

        let (_dir, file) = secret_file();
        let file_path = file.display().to_string();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file,
            FAST_BACKOFF,
        );
        let spotlight_settings = settings_with(Some(7), None, None, None, None);
        let collected = observe_all(
            &config,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
        let token = crate::crowdstrike_falcon::client::Falcon::new(fake.origin.clone())
            .unwrap()
            .token(CLIENT_ID, &secret, deadline())
            .await
            .unwrap();
        tracing::info!(?config, ?secret, ?token, "spotlight check secret audit");

        let (_, _, bundle) = verify_portable_result(
            &collected.receipt.inputs,
            &spotlight_settings,
            collected.started_at,
        );
        let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        let config_debug = format!("{config:?}");
        let secret_debug = format!("{secret:?}");
        let token_debug = format!("{token:?}");
        let logs = captured.text();

        assert!(fake.secrets().iter().any(|s| s == CLIENT_SECRET));
        assert!(fake.secrets().iter().any(|s| s == ACCESS_TOKEN));
        assert!(logs.contains("spotlight check secret audit"));

        for surface in [
            &receipt_json,
            &bundle_json,
            &config_debug,
            &secret_debug,
            &token_debug,
            &logs,
        ] {
            for forbidden in [CLIENT_SECRET, ACCESS_TOKEN, file_path.as_str()] {
                assert!(
                    !surface.contains(forbidden),
                    "secret material leaked into output"
                );
            }
        }
    }
}
