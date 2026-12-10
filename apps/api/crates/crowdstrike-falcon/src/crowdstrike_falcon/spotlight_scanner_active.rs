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
        portable::{self, Judge, Judged},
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
pub const INTERNET_FACING_HOST_GROUPS_PARAMETER: &str = "internetFacingHostGroups";
pub const INTERNET_FACING_HOST_TAGS_PARAMETER: &str = "internetFacingHostTags";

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
        passes_when: "Both host and Spotlight listings completed in full, required settings are configured, at least one active Falcon host and at least one Spotlight vulnerability record exist, every host has reduced_functionality_mode != yes, known internet exposure, and non-future last_seen within its cadence (internet_facing_max_seen_hours for internet-facing hosts, internal_max_seen_days for internal hosts), and the newest non-expired, non-future Spotlight updated_timestamp is within max_evaluation_age_days with zero unknown-status or far-future vulnerability records.",
        fails_when: "Listings completed in full, required settings are configured, active hosts and Spotlight records exist, and any host is in reduced_functionality_mode = yes or stale beyond its cadence, or Spotlight evaluations are older than max_evaluation_age_days while open or reopened vulnerabilities exist and no unknown-status or far-future records obscure freshness.",
        insufficient_when: "Hosts: READ or Vulnerabilities: READ is missing, Falcon Spotlight is unlicensed (HTTP 403), credentials are refused or expired (HTTP 401), HTTP 429 exceeded retries, pagination truncated, zero active hosts or zero open/closed Spotlight records were returned (making activation indistinguishable), required settings are unset, any host has missing/future last_seen, unknown/pending internet exposure, or unknown reduced_functionality_mode, or Spotlight evaluations contain unknown statuses, far-future timestamps, missing updated_timestamp, expired-only records, or stale evaluations with zero open vulnerabilities.",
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
        let host_undecided = self.hosts_unknown_exposure > 0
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

fn checked_inc(counter: &mut u32) -> bool {
    match counter.checked_add(1) {
        Some(next) => {
            *counter = next;
            true
        }
        None => false,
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
        Some(SpotlightExposureClaim::Pending | SpotlightExposureClaim::Unknown) => {
            HostExposure::Unknown
        }
        Some(SpotlightExposureClaim::No) | None => HostExposure::Internal,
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
                            Some(_) if exposure == HostExposure::Unknown => {
                                if !checked_inc(&mut undecided_hosts) {
                                    overflow = true;
                                    break;
                                }
                                (
                                    HostStanding::ExposureUnknown,
                                    "Host internet exposure is pending or unrecognized, so cadence tier cannot be judged."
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

    let hosts_summary = if let Some(error) = inputs.hosts_error {
        source_error_detail(error, HOSTS_ENDPOINT, HOSTS_SCOPE, "hosts")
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

    let description = if inputs.hosts_error.is_some()
        || inputs.spotlight_vulnerabilities_error.is_some()
    {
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
    use chrono::TimeZone;
    use open_compliance_google_workspace::portable::digest;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        connector_contract::health::HealthState,
        crowdstrike_falcon::{
            Config,
            client::{ClientSecret, SPOTLIGHT_CLOSED_PROBE_LIMIT, SPOTLIGHT_PAGE_LIMIT},
            deadline, observe_all,
            rules::{RuleSettings, SpotlightVulnerability},
            test_support::{
                ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page,
                after_page, hosts_page, secret_file, spotlight_closed_probe_path,
                spotlight_vulnerabilities_path,
            },
        },
        test_settings::Value as SettingValue,
    };

    const WORKSPACE: &str = "workspace-spotlight-test";
    const FAST_BACKOFF: StdDuration = StdDuration::from_millis(5);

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

    fn make_host(
        device_id: &str,
        last_seen: Option<DateTime<Utc>>,
        rfm: Option<&str>,
        groups: &[&str],
        tags: &[&str],
    ) -> Host {
        Host {
            device_id: device_id.to_owned(),
            serial_number: Some(format!("SN-{device_id}")),
            hostname: Some(format!("{device_id}.example")),
            platform_name: Some("Linux".to_owned()),
            os_version: Some("Ubuntu 24.04".to_owned()),
            agent_version: Some("7.20.0".to_owned()),
            last_seen,
            status: Some("normal".to_owned()),
            reduced_functionality_mode: rfm.map(str::to_owned),
            product_type_desc: Some("Server".to_owned()),
            internet_exposure: None,
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            sensor_update_policy: None,
        }
    }

    fn make_vuln(
        id: &str,
        aid: Option<&str>,
        status: Option<&str>,
        created: Option<DateTime<Utc>>,
        updated: Option<DateTime<Utc>>,
        internet_exposure: Option<&str>,
    ) -> SpotlightVulnerability {
        SpotlightVulnerability {
            id: id.to_owned(),
            aid: aid.map(str::to_owned),
            status: status.map(str::to_owned),
            created_timestamp: created,
            updated_timestamp: updated,
            cve_id: Some("CVE-2026-1000".to_owned()),
            cve_severity: Some("HIGH".to_owned()),
            hostname: aid.map(|id| format!("{id}.example")),
            platform_name: Some("Linux".to_owned()),
            internet_exposure: internet_exposure.map(str::to_owned),
        }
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

    fn exported_for(document: Value) -> portable::Bundle {
        let mut canonical = document.clone();
        canonical.sort_all_objects();
        let expected = digest(&serde_json::to_vec(&canonical).unwrap());
        let hex = expected.strip_prefix("sha256:").unwrap();
        portable::Bundle {
            format: portable::FORMAT.to_owned(),
            workspace_id: WORKSPACE.to_owned(),
            check_id: format!("{}-{hex}", RULE.check_prefix),
            record: document,
        }
    }

    #[tokio::test]
    async fn healthy_hosts_and_recent_spotlight_evaluations_pass_and_replay_offline() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host_json(
                        "aid-web-1",
                        "web-01.example",
                        Some(now - Duration::hours(6)),
                        Some("no"),
                        &["GRP-DMZ"],
                        &[],
                    ),
                    host_json(
                        "aid-api-2",
                        "api-02.example",
                        Some(now - Duration::hours(12)),
                        Some("no"),
                        &[],
                        &["FalconGroupingTags/Public-Edge"],
                    ),
                    host_json(
                        "aid-app-3",
                        "app-03.example",
                        Some(now - Duration::days(5)),
                        Some("no"),
                        &["grp-internal"],
                        &[],
                    ),
                ],
                None,
                None,
                Some(3),
                Vec::new(),
            ))],
        );
        let updated_recent = now - Duration::days(2);
        let created_older = now - Duration::days(10);
        let updated_newer = now - Duration::hours(4);
        let created_newer = now - Duration::days(3);
        fake.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "vuln-1",
                    Some("aid-web-1"),
                    "open",
                    Some(created_older),
                    Some(updated_recent),
                    "CVE-2026-0001",
                    Some("Yes"),
                )],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        fake.set(
            &spotlight_closed_probe_path(),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "vuln-2",
                    Some("aid-app-3"),
                    "closed",
                    Some(created_newer),
                    Some(updated_newer),
                    "CVE-2026-0002",
                    Some("No"),
                )],
                None,
                Some(SPOTLIGHT_CLOSED_PROBE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );

        let (_dir, secret) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            secret,
            FAST_BACKOFF,
        );
        let spotlight_settings = settings_with(
            Some(7),
            None,
            None,
            Some(vec!["  grp-dmz  ", "GRP-DMZ"]),
            Some(vec!["falcongroupingtags/public-edge"]),
        );
        let collected = observe_all(
            &config,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;

        assert_eq!(collected.health.state, HealthState::Verified);
        let rule_receipt = collected
            .receipt
            .spotlight_scanner_active
            .as_ref()
            .expect("spotlight rule receipt recorded");
        assert_eq!(rule_receipt.assessment.outcome, Outcome::Passed);
        assert_eq!(rule_receipt.assessment.coverage, CoverageState::Complete);
        assert_eq!(
            rule_receipt.assessment.spotlight_api_status,
            SpotlightApiStatus::Active
        );
        assert_eq!(rule_receipt.assessment.total_hosts, 3);
        assert_eq!(rule_receipt.assessment.healthy_hosts, 3);
        assert_eq!(rule_receipt.assessment.reduced_functionality_hosts, 0);
        assert_eq!(rule_receipt.assessment.stale_hosts, 0);
        assert_eq!(rule_receipt.assessment.undecided_hosts, 0);
        assert_eq!(rule_receipt.assessment.internet_facing_hosts, 2);
        assert_eq!(rule_receipt.assessment.internal_hosts, 1);
        assert_eq!(rule_receipt.assessment.evaluated_vulnerabilities, 2);
        assert_eq!(rule_receipt.assessment.open_vulnerabilities, 1);
        assert_eq!(
            rule_receipt.assessment.newest_updated_timestamp,
            Some(updated_newer)
        );
        assert_eq!(
            rule_receipt.assessment.newest_created_timestamp,
            Some(created_newer)
        );
        assert_eq!(
            collected
                .receipt
                .replay_rule(RULE_ID, Some(&spotlight_settings)),
            Some(Outcome::Passed)
        );

        let (_, check, _) = verify_portable_result(
            &collected.receipt.inputs,
            &spotlight_settings,
            collected.started_at,
        );
        let partial = check
            .observations()
            .iter()
            .find(|obs| obs.key == "partial-coverage")
            .expect("partial-coverage observation present");
        assert!(partial.detail.contains("cloud-managed zero-scan"));
        assert!(partial.detail.contains("Falcon-sensor hosts only"));

        // Closed-only recent evaluations also pass (Spotlight is active with zero open findings).
        let mut closed_inputs = Inputs::empty(now);
        closed_inputs.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(2)),
            Some("no"),
            &[],
            &[],
        )];
        closed_inputs.spotlight_vulnerabilities = vec![make_vuln(
            "v-closed",
            Some("aid-1"),
            Some("closed"),
            Some(now - Duration::days(3)),
            Some(now - Duration::days(1)),
            Some("No"),
        )];
        let (closed_assessment, _, _) =
            verify_portable_result(&closed_inputs, &spotlight_settings, now);
        assert_eq!(closed_assessment.outcome, Outcome::Passed);
        assert_eq!(closed_assessment.open_vulnerabilities, 0);
        assert_eq!(
            closed_assessment.spotlight_api_status,
            SpotlightApiStatus::Active
        );
    }

    #[tokio::test]
    async fn reduced_functionality_mode_host_fails_and_replays_offline() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host_json(
                        "aid-healthy",
                        "healthy.example",
                        Some(now - Duration::hours(1)),
                        Some("no"),
                        &[],
                        &[],
                    ),
                    host_json(
                        "aid-rfm",
                        "rfm.example",
                        Some(now - Duration::hours(1)),
                        Some(" YES "),
                        &[],
                        &[],
                    ),
                ],
                None,
                None,
                Some(2),
                Vec::new(),
            ))],
        );
        fake.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "vuln-1",
                    Some("aid-healthy"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(2)),
                    "CVE-2026-0010",
                    Some("No"),
                )],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );

        let (_dir, secret) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            secret,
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

        let (assessment, _, _) = verify_portable_result(
            &collected.receipt.inputs,
            &spotlight_settings,
            collected.started_at,
        );
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.healthy_hosts, 1);
        assert_eq!(assessment.reduced_functionality_hosts, 1);
        assert_eq!(
            assessment
                .hosts
                .iter()
                .find(|h| h.device_id == "aid-rfm")
                .unwrap()
                .standing,
            HostStanding::ReducedFunctionality
        );
    }

    #[test]
    fn stale_hosts_beyond_internet_facing_and_internal_cadences_fail() {
        let now = Utc::now();
        let recent_vuln = |aid: &str, exposure: Option<&str>| {
            make_vuln(
                "v-1",
                Some(aid),
                Some("open"),
                Some(now - Duration::days(2)),
                Some(now - Duration::hours(3)),
                exposure,
            )
        };

        // 1. Internet-facing via Spotlight host_info.internet_exposure == "Yes" when groups/tags
        //    are unset: 25 hours old exceeds the 24-hour default cadence -> Failed.
        let mut inputs = Inputs::empty(now);
        inputs.hosts = vec![make_host(
            "aid-exposed",
            Some(now - Duration::hours(25)),
            Some("no"),
            &[],
            &[],
        )];
        inputs.spotlight_vulnerabilities = vec![recent_vuln("aid-exposed", Some("yes"))];
        let defaults_plus_eval = settings_with(Some(7), None, None, None, None);
        let (assessment, _, _) = verify_portable_result(&inputs, &defaults_plus_eval, now);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.internet_facing_hosts, 1);
        assert_eq!(assessment.stale_hosts, 1);

        // 2. Exact boundary: 24 hours internet-facing, 14 days internal, 7 days Spotlight -> Pass.
        let mut boundary = Inputs::empty(now);
        boundary.hosts = vec![
            make_host(
                "aid-if",
                Some(now - Duration::hours(24)),
                Some("no"),
                &["DMZ"],
                &[],
            ),
            make_host(
                "aid-int",
                Some(now - Duration::days(14)),
                Some("no"),
                &[],
                &[],
            ),
        ];
        boundary.spotlight_vulnerabilities = vec![make_vuln(
            "v-boundary",
            Some("aid-int"),
            Some("open"),
            Some(now - Duration::days(10)),
            Some(now - Duration::days(7)),
            Some("No"),
        )];
        let group_settings = settings_with(Some(7), None, None, Some(vec!["dmz"]), None);
        let (boundary_assessment, _, _) = verify_portable_result(&boundary, &group_settings, now);
        assert_eq!(boundary_assessment.outcome, Outcome::Passed);
        assert_eq!(boundary_assessment.internet_facing_hosts, 1);
        assert_eq!(boundary_assessment.internal_hosts, 1);

        // 3. Operator tightens internet_facing_max_seen_hours to 12 -> same 24h host fails.
        let tighter = settings_with(Some(7), Some(12), Some(14), Some(vec!["dmz"]), None);
        let (tighter_assessment, _, _) = verify_portable_result(&boundary, &tighter, now);
        assert_eq!(tighter_assessment.outcome, Outcome::Failed);
        assert_eq!(tighter_assessment.stale_hosts, 1);

        // 4. Internal host at 15 days exceeds 14-day default cadence -> Failed.
        let mut stale_internal = Inputs::empty(now);
        stale_internal.hosts = vec![make_host(
            "aid-int-stale",
            Some(now - Duration::days(15)),
            Some("no"),
            &[],
            &[],
        )];
        stale_internal.spotlight_vulnerabilities = vec![recent_vuln("aid-int-stale", Some("No"))];
        let (stale_assessment, _, _) =
            verify_portable_result(&stale_internal, &defaults_plus_eval, now);
        assert_eq!(stale_assessment.outcome, Outcome::Failed);
        assert_eq!(stale_assessment.internal_hosts, 1);
        assert_eq!(stale_assessment.stale_hosts, 1);
    }

    #[test]
    fn stale_spotlight_with_open_or_reopen_fails_while_closed_only_is_insufficient() {
        let now = Utc::now();
        let settings = settings_with(Some(7), None, None, None, None);

        // Open vulnerability with stale updated_timestamp (10 days > 7 days) -> Failed.
        let mut open_stale = Inputs::empty(now);
        open_stale.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(2)),
            Some("no"),
            &[],
            &[],
        )];
        open_stale.spotlight_vulnerabilities = vec![make_vuln(
            "v-open-stale",
            Some("aid-1"),
            Some("open"),
            Some(now - Duration::days(20)),
            Some(now - Duration::days(10)),
            Some("No"),
        )];
        let (open_assessment, _, _) = verify_portable_result(&open_stale, &settings, now);
        assert_eq!(open_assessment.outcome, Outcome::Failed);
        assert_eq!(
            open_assessment.spotlight_api_status,
            SpotlightApiStatus::StaleEvaluations
        );
        assert_eq!(open_assessment.open_vulnerabilities, 1);

        // Reopened vulnerability with stale updated_timestamp -> Failed.
        let mut reopen_stale = open_stale.clone();
        reopen_stale.spotlight_vulnerabilities[0].status = Some("reopen".to_owned());
        let (reopen_assessment, _, _) = verify_portable_result(&reopen_stale, &settings, now);
        assert_eq!(reopen_assessment.outcome, Outcome::Failed);
        assert_eq!(
            reopen_assessment.spotlight_api_status,
            SpotlightApiStatus::StaleEvaluations
        );

        // Closed-only historical record with stale updated_timestamp -> InsufficientEvidence.
        let mut closed_stale = open_stale.clone();
        closed_stale.spotlight_vulnerabilities[0].status = Some("closed".to_owned());
        let (closed_assessment, _, _) = verify_portable_result(&closed_stale, &settings, now);
        assert_eq!(closed_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(closed_assessment.coverage, CoverageState::Complete);
        assert_eq!(
            closed_assessment.spotlight_api_status,
            SpotlightApiStatus::StaleNoOpenVulnerabilities
        );

        // Records present, all missing updated_timestamp -> InsufficientEvidence.
        let mut no_ts = open_stale;
        no_ts.spotlight_vulnerabilities[0].updated_timestamp = None;
        let (no_ts_assessment, _, _) = verify_portable_result(&no_ts, &settings, now);
        assert_eq!(no_ts_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            no_ts_assessment.spotlight_api_status,
            SpotlightApiStatus::TimestampUnknown
        );
    }

    #[test]
    fn zero_spotlight_records_zero_hosts_and_unknown_host_fields_yield_insufficient() {
        let now = Utc::now();
        let settings = settings_with(Some(7), None, None, None, None);

        // Zero Spotlight records makes module activation indistinguishable -> InsufficientEvidence
        // with Complete coverage so connection health stays verified.
        let mut zero_vulns = Inputs::empty(now);
        zero_vulns.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(1)),
            Some("no"),
            &[],
            &[],
        )];
        let (zero_vulns_assessment, check, _) = verify_portable_result(&zero_vulns, &settings, now);
        assert_eq!(zero_vulns_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(zero_vulns_assessment.coverage, CoverageState::Complete);
        assert!(check.collection().coverage.complete_for_connection());
        assert_eq!(
            zero_vulns_assessment.spotlight_api_status,
            SpotlightApiStatus::NoRecords
        );

        // Zero active hosts -> InsufficientEvidence.
        let mut zero_hosts = Inputs::empty(now);
        zero_hosts.spotlight_vulnerabilities = vec![make_vuln(
            "v-1",
            Some("aid-gone"),
            Some("open"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(2)),
            Some("No"),
        )];
        let (zero_hosts_assessment, _, _) = verify_portable_result(&zero_hosts, &settings, now);
        assert_eq!(zero_hosts_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(zero_hosts_assessment.total_hosts, 0);

        // Host missing last_seen -> InsufficientEvidence.
        let mut missing_seen = Inputs::empty(now);
        missing_seen.hosts = vec![make_host("aid-noseen", None, Some("no"), &[], &[])];
        missing_seen.spotlight_vulnerabilities = zero_hosts.spotlight_vulnerabilities.clone();
        let (missing_seen_assessment, _, _) = verify_portable_result(&missing_seen, &settings, now);
        assert_eq!(
            missing_seen_assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(missing_seen_assessment.undecided_hosts, 1);
        assert_eq!(
            missing_seen_assessment.hosts[0].standing,
            HostStanding::LastSeenUnknown
        );

        // Host with unknown reduced_functionality_mode -> InsufficientEvidence.
        let mut unknown_rfm = Inputs::empty(now);
        unknown_rfm.hosts = vec![make_host(
            "aid-rfm-unknown",
            Some(now - Duration::hours(1)),
            Some(""),
            &[],
            &[],
        )];
        unknown_rfm.spotlight_vulnerabilities = zero_hosts.spotlight_vulnerabilities;
        let (unknown_rfm_assessment, _, _) = verify_portable_result(&unknown_rfm, &settings, now);
        assert_eq!(
            unknown_rfm_assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(unknown_rfm_assessment.undecided_hosts, 1);
        assert_eq!(
            unknown_rfm_assessment.hosts[0].standing,
            HostStanding::RfmUnknown
        );
    }

    #[test]
    fn defaults_unset_max_evaluation_age_and_normalization_follow_contract() {
        assert!(MAX_EVALUATION_AGE_DAYS.default.is_none());
        assert_eq!(
            INTERNET_FACING_MAX_SEEN_HOURS.default.map(|s| s.as_value()),
            Some(SettingValue::Label {
                label: "24".to_owned()
            })
        );
        assert_eq!(
            INTERNAL_MAX_SEEN_DAYS.default.map(|s| s.as_value()),
            Some(SettingValue::Days { days: 14 })
        );
        assert!(INTERNET_FACING_HOST_GROUPS.default.is_none());
        assert!(INTERNET_FACING_HOST_TAGS.default.is_none());

        let now = Utc::now();
        let mut inputs = Inputs::empty(now);
        inputs.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(1)),
            Some("yes"),
            &[],
            &[],
        )];
        inputs.spotlight_vulnerabilities = vec![make_vuln(
            "v-1",
            Some("aid-1"),
            Some("open"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(1)),
            Some("No"),
        )];

        // Unset max_evaluation_age_days yields InsufficientEvidence with SettingNotSet and
        // blocking_settings, while keeping connection coverage complete.
        let default_settings = Settings::defaults(PARAMETERS.parameters);
        assert!(default_settings.conforms(PARAMETERS.parameters));
        let (unset_assessment, unset_check, _) =
            verify_portable_result(&inputs, &default_settings, now);
        assert_eq!(unset_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            unset_assessment.coverage_reasons,
            vec![CoverageReason::SettingNotSet]
        );
        assert_eq!(
            unset_assessment.missing_parameters,
            vec![MAX_EVALUATION_AGE_PARAMETER.to_owned()]
        );
        assert_eq!(
            unset_check.blocking_settings(),
            [MAX_EVALUATION_AGE_DAYS.key]
        );
        assert!(unset_check.collection().coverage.complete_for_connection());

        // Setting max_evaluation_age_days replays the exact same receipt inputs to Failed (RFM).
        let configured = settings_with(Some(7), None, None, None, None);
        let receipt = RuleReceipt::new(&inputs, &default_settings);
        assert_eq!(
            receipt.replay_recorded(&inputs),
            Some(Outcome::InsufficientEvidence)
        );
        assert_eq!(assess(&inputs, &configured).outcome, Outcome::Failed);
    }

    #[tokio::test]
    async fn http_403_401_429_and_spotlight_pagination_gaps_classify_accurately() {
        let now = Utc::now();
        let spotlight_settings = settings_with(Some(7), None, None, None, None);

        // 1. HTTP 403 on Spotlight (unlicensed or missing Vulnerabilities: READ) -> MissingPermission,
        //    Hosts still succeeds, health is Degraded (not Revoked).
        let fake_403 = FakeFalcon::start().await;
        fake_403.serve_extra_endpoints_empty();
        fake_403.set(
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
        fake_403.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({"errors": [{"code": 403, "message": "access denied, missing Vulnerabilities: READ"}]}),
            )],
        );
        let (_dir1, secret1) = secret_file();
        let config1 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_403.origin.clone(),
            CLIENT_ID,
            secret1,
            FAST_BACKOFF,
        );
        let collected_403 = observe_all(
            &config1,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        assert_eq!(collected_403.health.state, HealthState::Degraded);
        assert_eq!(
            collected_403.health.reason,
            Some(CoverageReason::MissingPermission)
        );
        assert!(collected_403.receipt.inputs.hosts_error.is_none());
        assert_eq!(
            collected_403.receipt.inputs.spotlight_vulnerabilities_error,
            Some(SourceError::ScopeDenied)
        );
        let (a403, check403, _) = verify_portable_result(
            &collected_403.receipt.inputs,
            &spotlight_settings,
            collected_403.started_at,
        );
        assert_eq!(a403.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a403.coverage_reasons,
            vec![CoverageReason::MissingPermission]
        );
        assert_eq!(
            a403.spotlight_api_status,
            SpotlightApiStatus::Error {
                error: SourceError::ScopeDenied
            }
        );
        assert!(
            check403
                .observations()
                .iter()
                .any(|o| o.key == format!("scope-{VULNERABILITIES_SCOPE}"))
        );

        // 2. HTTP 401 on Spotlight -> Authentication -> SourceUnavailable (NEVER MissingPermission)
        //    and Revoked health.
        let fake_401 = FakeFalcon::start().await;
        fake_401.serve_extra_endpoints_empty();
        fake_401.set(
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
        fake_401.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::status(StatusCode::UNAUTHORIZED)],
        );
        let (_dir2, secret2) = secret_file();
        let config2 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_401.origin.clone(),
            CLIENT_ID,
            secret2,
            FAST_BACKOFF,
        );
        let collected_401 = observe_all(
            &config2,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        assert_eq!(collected_401.health.state, HealthState::Revoked);
        assert_eq!(collected_401.health.reason, None);
        let (a401, _, _) = verify_portable_result(
            &collected_401.receipt.inputs,
            &spotlight_settings,
            collected_401.started_at,
        );
        assert_eq!(a401.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a401.coverage_reasons,
            vec![CoverageReason::SourceUnavailable]
        );

        // 3. HTTP 429 beyond retries on Spotlight -> RateLimit -> InsufficientEvidence.
        let fake_429 = FakeFalcon::start().await;
        fake_429.serve_extra_endpoints_empty();
        fake_429.set(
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
        fake_429.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
        );
        let (_dir3, secret3) = secret_file();
        let config3 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_429.origin.clone(),
            CLIENT_ID,
            secret3,
            FAST_BACKOFF,
        );
        let collected_429 = observe_all(
            &config3,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        assert_eq!(
            collected_429.receipt.inputs.spotlight_vulnerabilities_error,
            Some(SourceError::RateLimited)
        );
        assert!(fake_429.hits(&spotlight_vulnerabilities_path(None)) > 1);
        let (a429, _, _) = verify_portable_result(
            &collected_429.receipt.inputs,
            &spotlight_settings,
            collected_429.started_at,
        );
        assert_eq!(a429.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a429.coverage_reasons, vec![CoverageReason::RateLimit]);

        // 4. Multi-page `after` pagination succeeds when every page completes up to `total`.
        let fake_paged = FakeFalcon::start().await;
        fake_paged.serve_extra_endpoints_empty();
        fake_paged.set(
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
        fake_paged.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-page-1",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(10)),
                    Some(now - Duration::days(9)),
                    "CVE-2026-0101",
                    Some("No"),
                )],
                Some("cursor-2"),
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        fake_paged.set(
            &spotlight_vulnerabilities_path(Some("cursor-2")),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-page-2",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(3)),
                    "CVE-2026-0102",
                    Some("No"),
                )],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(2),
                Vec::new(),
            ))],
        );
        let (_dir4, secret4) = secret_file();
        let config4 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_paged.origin.clone(),
            CLIENT_ID,
            secret4,
            FAST_BACKOFF,
        );
        let collected_paged = observe_all(
            &config4,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        let (a_paged, _, _) = verify_portable_result(
            &collected_paged.receipt.inputs,
            &spotlight_settings,
            collected_paged.started_at,
        );
        assert_eq!(a_paged.outcome, Outcome::Passed);
        assert_eq!(a_paged.evaluated_vulnerabilities, 2);

        // 5. Truncated pagination (no `after` token while `seen < total`) -> PaginationGap ->
        //    InsufficientEvidence, never a pass.
        let fake_trunc = FakeFalcon::start().await;
        fake_trunc.serve_extra_endpoints_empty();
        fake_trunc.set(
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
        fake_trunc.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-only-1",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(1)),
                    "CVE-2026-0103",
                    Some("No"),
                )],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(5),
                Vec::new(),
            ))],
        );
        let (_dir5, secret5) = secret_file();
        let config5 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_trunc.origin.clone(),
            CLIENT_ID,
            secret5,
            FAST_BACKOFF,
        );
        let collected_trunc = observe_all(
            &config5,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        assert_eq!(
            collected_trunc
                .receipt
                .inputs
                .spotlight_vulnerabilities_error,
            Some(SourceError::PaginationGap)
        );
        let (a_trunc, _, _) = verify_portable_result(
            &collected_trunc.receipt.inputs,
            &spotlight_settings,
            collected_trunc.started_at,
        );
        assert_eq!(a_trunc.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a_trunc.coverage_reasons,
            vec![CoverageReason::PaginationGap]
        );

        // 6. Missing Hosts: READ (HTTP 403 on hosts while Spotlight returns 200) ->
        //    MissingPermission naming Hosts: READ.
        let fake_no_hosts = FakeFalcon::start().await;
        fake_no_hosts.serve_extra_endpoints_empty();
        fake_no_hosts.deny_hosts_scope();
        fake_no_hosts.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-hosts-403",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(1)),
                    "CVE-2026-0104",
                    Some("No"),
                )],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );
        let (_dir6, secret6) = secret_file();
        let config6 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_no_hosts.origin.clone(),
            CLIENT_ID,
            secret6,
            FAST_BACKOFF,
        );
        let collected_no_hosts = observe_all(
            &config6,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        let (a_no_hosts, check_no_hosts, _) = verify_portable_result(
            &collected_no_hosts.receipt.inputs,
            &spotlight_settings,
            collected_no_hosts.started_at,
        );
        assert_eq!(a_no_hosts.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            a_no_hosts.coverage_reasons,
            vec![CoverageReason::MissingPermission]
        );
        assert!(
            check_no_hosts
                .observations()
                .iter()
                .any(|o| o.key == format!("scope-{HOSTS_SCOPE}"))
        );

        // 7. Repeated `after` cursor loop on Spotlight -> PaginationGap -> InsufficientEvidence.
        let fake_loop = FakeFalcon::start().await;
        fake_loop.serve_extra_endpoints_empty();
        fake_loop.set(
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
        fake_loop.set(
            &spotlight_vulnerabilities_path(None),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-loop-1",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(1)),
                    "CVE-2026-0105",
                    Some("No"),
                )],
                Some("loop-tok"),
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(3),
                Vec::new(),
            ))],
        );
        fake_loop.set(
            &spotlight_vulnerabilities_path(Some("loop-tok")),
            vec![Page::ok(after_page(
                vec![vuln_json(
                    "v-loop-2",
                    Some("aid-1"),
                    "open",
                    Some(now - Duration::days(2)),
                    Some(now - Duration::hours(1)),
                    "CVE-2026-0106",
                    Some("No"),
                )],
                Some("loop-tok"),
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(3),
                Vec::new(),
            ))],
        );
        let (_dir7, secret7) = secret_file();
        let config7 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_loop.origin.clone(),
            CLIENT_ID,
            secret7,
            FAST_BACKOFF,
        );
        let collected_loop = observe_all(
            &config7,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        assert_eq!(
            collected_loop
                .receipt
                .inputs
                .spotlight_vulnerabilities_error,
            Some(SourceError::PaginationGap)
        );
        let (a_loop, _, _) = verify_portable_result(
            &collected_loop.receipt.inputs,
            &spotlight_settings,
            collected_loop.started_at,
        );
        assert_eq!(a_loop.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_loop.coverage_reasons, vec![CoverageReason::PaginationGap]);

        // 8. Transient HTTP 429 followed by 200 OK recovers and passes.
        let fake_retry = FakeFalcon::start().await;
        fake_retry.serve_extra_endpoints_empty();
        fake_retry.set(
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
        fake_retry.set(
            &spotlight_vulnerabilities_path(None),
            vec![
                Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
                Page::ok(after_page(
                    vec![vuln_json(
                        "v-retry-ok",
                        Some("aid-1"),
                        "open",
                        Some(now - Duration::days(2)),
                        Some(now - Duration::hours(1)),
                        "CVE-2026-0107",
                        Some("No"),
                    )],
                    None,
                    Some(SPOTLIGHT_PAGE_LIMIT),
                    Some(1),
                    Vec::new(),
                )),
            ],
        );
        let (_dir8, secret8) = secret_file();
        let config8 = Config::fixture_with_backoff(
            WORKSPACE,
            fake_retry.origin.clone(),
            CLIENT_ID,
            secret8,
            FAST_BACKOFF,
        );
        let collected_retry = observe_all(
            &config8,
            None,
            &rule_settings(spotlight_settings.clone()),
            deadline(),
        )
        .await;
        assert_eq!(fake_retry.hits(&spotlight_vulnerabilities_path(None)), 2);
        let (a_retry, _, _) = verify_portable_result(
            &collected_retry.receipt.inputs,
            &spotlight_settings,
            collected_retry.started_at,
        );
        assert_eq!(a_retry.outcome, Outcome::Passed);

        // 9. Unrelated rule scope failure (e.g. Alerts: READ in missing_scopes) never leaks into
        //    Spotlight's observations or verdict.
        let mut isolated_inputs = collected_paged.receipt.inputs.clone();
        isolated_inputs.alerts_error = Some(SourceError::ScopeDenied);
        isolated_inputs
            .missing_scopes
            .push("Alerts: READ".to_owned());
        let (a_iso, check_iso, _) = verify_portable_result(
            &isolated_inputs,
            &spotlight_settings,
            collected_paged.started_at,
        );
        assert_eq!(a_iso.outcome, Outcome::Passed);
        assert!(
            !check_iso
                .observations()
                .iter()
                .any(|o| o.key.contains("Alerts"))
        );
    }

    #[test]
    fn portable_replay_rejects_tampering_and_overflow_in_judged_inputs() {
        let now = Utc::now();
        let settings = settings_with(Some(7), None, None, None, None);
        let mut inputs = Inputs::empty(now);
        inputs.hosts = vec![make_host(
            "aid-rfm",
            Some(now - Duration::hours(1)),
            Some("yes"),
            &[],
            &[],
        )];
        inputs.spotlight_vulnerabilities = vec![make_vuln(
            "v-1",
            Some("aid-rfm"),
            Some("open"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(1)),
            Some("No"),
        )];

        let (_, _, bundle) = verify_portable_result(&inputs, &settings, now);

        // Tamper outcome from failed -> passed: replay must reject.
        let mut tampered_outcome = bundle.record.clone();
        tampered_outcome["outcome"] = json!("passed");
        let tampered_bundle = exported_for(tampered_outcome);
        let bytes = serde_json::to_vec(&tampered_bundle).unwrap();
        let expected = digest(&bytes);
        assert!(
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).is_err(),
            "tampered outcome must be rejected"
        );

        // Tamper judged inputs: u32 overflow in checked_add must be rejected.
        let overflow = JudgedInputs {
            judged: true,
            total_hosts: u32::MAX,
            rfm_hosts: 1,
            internet_facing_hosts_with_last_seen: u32::MAX,
            oldest_internet_facing_last_seen: Some(now),
            ..JudgedInputs::default()
        };
        assert!(!overflow.consistent(now));
        assert!(
            overflow
                .outcome(&Parameters::from_settings(&settings), now)
                .is_none()
        );

        // Mismatched total_hosts sum.
        let sum_mismatch = JudgedInputs {
            judged: true,
            total_hosts: 5,
            rfm_hosts: 1,
            internal_hosts_with_last_seen: 1,
            oldest_internal_last_seen: Some(now),
            ..JudgedInputs::default()
        };
        assert!(!sum_mismatch.consistent(now));

        // Missing oldest timestamp when host count > 0.
        let missing_oldest = JudgedInputs {
            judged: true,
            total_hosts: 1,
            internal_hosts_with_last_seen: 1,
            oldest_internal_last_seen: None,
            ..JudgedInputs::default()
        };
        assert!(!missing_oldest.consistent(now));

        // Missing oldest timestamp when hosts_unknown_exposure > 0.
        let missing_unknown_exposure_oldest = JudgedInputs {
            judged: true,
            total_hosts: 1,
            hosts_unknown_exposure: 1,
            oldest_unknown_exposure_last_seen: None,
            ..JudgedInputs::default()
        };
        assert!(!missing_unknown_exposure_oldest.consistent(now));

        // open_vulnerabilities + unknown_status_vulnerabilities > evaluated_vulnerabilities.
        let bad_vuln_counts = JudgedInputs {
            judged: true,
            evaluated_vulnerabilities: 1,
            open_vulnerabilities: 1,
            unknown_status_vulnerabilities: 1,
            ..JudgedInputs::default()
        };
        assert!(!bad_vuln_counts.consistent(now));

        // evaluated_vulnerabilities == 0 with non-null newest_updated_timestamp or future counts.
        let phantom_ts = JudgedInputs {
            judged: true,
            evaluated_vulnerabilities: 0,
            newest_updated_timestamp: Some(now),
            ..JudgedInputs::default()
        };
        assert!(!phantom_ts.consistent(now));

        let phantom_future = JudgedInputs {
            judged: true,
            evaluated_vulnerabilities: 0,
            future_timestamp_vulnerabilities: 1,
            ..JudgedInputs::default()
        };
        assert!(!phantom_future.consistent(now));

        // Non-conforming settings label in portable replay must be rejected.
        let mut bad_settings = bundle.record;
        bad_settings["settings"][0]["label"] = json!("Tampered label");
        let bad_settings_bundle = exported_for(bad_settings);
        let bad_bytes = serde_json::to_vec(&bad_settings_bundle).unwrap();
        let bad_expected = digest(&bad_bytes);
        assert!(
            portable::verify_judged(bad_bytes.as_slice(), &bad_expected, [RULE], &[JUDGE]).is_err(),
            "non-conforming settings must be rejected"
        );
    }

    #[test]
    fn large_fleet_of_400_hosts_trims_within_64_kib_prioritizing_failing_hosts_and_replays() {
        let now = Utc::now();
        let settings = settings_with(Some(7), None, None, None, None);
        let mut inputs = Inputs::empty(now);
        inputs.hosts.push(make_host(
            "aid-zz-rfm",
            Some(now - Duration::hours(1)),
            Some("yes"),
            &[],
            &[],
        ));
        inputs.hosts.push(make_host(
            "aid-zz-stale",
            Some(now - Duration::days(30)),
            Some("no"),
            &[],
            &[],
        ));
        for index in 0..398usize {
            inputs.hosts.push(make_host(
                &format!("aid-healthy-{index:04}"),
                Some(now - Duration::hours(2)),
                Some("no"),
                &[],
                &[],
            ));
        }
        inputs.spotlight_vulnerabilities = vec![make_vuln(
            "v-1",
            Some("aid-healthy-0000"),
            Some("open"),
            Some(now - Duration::days(3)),
            Some(now - Duration::hours(2)),
            Some("No"),
        )];

        let (assessment, check, bundle) = verify_portable_result(&inputs, &settings, now);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.total_hosts, 400);
        assert_eq!(assessment.reduced_functionality_hosts, 1);
        assert_eq!(assessment.stale_hosts, 1);
        assert_eq!(assessment.healthy_hosts, 398);

        let serialized = serde_json::to_vec(&bundle).unwrap();
        assert!(serialized.len() <= portable::MAX_BYTES);

        let keys: Vec<&str> = check
            .observations()
            .iter()
            .map(|obs| obs.key.as_str())
            .collect();
        assert!(keys.contains(&"host-aid-zz-rfm"));
        assert!(keys.contains(&"host-aid-zz-stale"));
        assert!(keys.contains(&"hosts-not-listed"));
        let listed_hosts = keys.iter().filter(|key| key.starts_with("host-")).count();
        assert!(listed_hosts < 400);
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
    async fn no_secrets_appear_in_logs_receipt_or_spotlight_portable_record() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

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
        let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();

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

    #[tokio::test]
    async fn after_cursor_trailing_token_completes_and_stalled_pages_fail_closed() {
        let now = Utc::now();
        let spotlight_settings = settings_with(Some(7), None, None, None, None);

        // 1. Final short page with `seen_ids.len() == total` and non-empty trailing `after` token
        //    terminates cleanly without issuing a redundant follow-up fetch.
        {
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
                        "v-final-1",
                        Some("aid-1"),
                        "open",
                        Some(now - Duration::days(2)),
                        Some(now - Duration::hours(1)),
                        "CVE-2026-0201",
                        Some("No"),
                    )],
                    Some("trailing-tok"),
                    Some(SPOTLIGHT_PAGE_LIMIT),
                    Some(1),
                    Vec::new(),
                ))],
            );
            let (_dir, secret) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                secret,
                FAST_BACKOFF,
            );
            let collected = observe_all(
                &config,
                None,
                &rule_settings(spotlight_settings.clone()),
                deadline(),
            )
            .await;
            assert_eq!(
                collected.receipt.inputs.spotlight_vulnerabilities_error,
                None
            );
            assert_eq!(
                fake.hits(&spotlight_vulnerabilities_path(Some("trailing-tok"))),
                0
            );
            let (assessment, _, _) = verify_portable_result(
                &collected.receipt.inputs,
                &spotlight_settings,
                collected.started_at,
            );
            assert_eq!(assessment.outcome, Outcome::Passed);
            assert_eq!(assessment.evaluated_vulnerabilities, 1);
        }

        // 2. Stalled empty page with rotating `after` cursor while `seen < total` returns
        //    PaginationGap immediately.
        {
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
                    Vec::new(),
                    Some("stalled-empty-tok"),
                    Some(SPOTLIGHT_PAGE_LIMIT),
                    Some(5),
                    Vec::new(),
                ))],
            );
            let (_dir, secret) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                secret,
                FAST_BACKOFF,
            );
            let collected = observe_all(
                &config,
                None,
                &rule_settings(spotlight_settings.clone()),
                deadline(),
            )
            .await;
            assert_eq!(
                collected.receipt.inputs.spotlight_vulnerabilities_error,
                Some(SourceError::PaginationGap)
            );
            assert_eq!(
                fake.hits(&spotlight_vulnerabilities_path(Some("stalled-empty-tok"))),
                0
            );
            let (assessment, _, _) = verify_portable_result(
                &collected.receipt.inputs,
                &spotlight_settings,
                collected.started_at,
            );
            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::PaginationGap]
            );
        }

        // 3. Stalled all-duplicate-ID page with rotating `after` cursor while `seen < total`
        //    returns PaginationGap immediately.
        {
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
                        "v-dup",
                        Some("aid-1"),
                        "open",
                        Some(now - Duration::days(2)),
                        Some(now - Duration::hours(1)),
                        "CVE-2026-0202",
                        Some("No"),
                    )],
                    Some("dup-tok-2"),
                    Some(SPOTLIGHT_PAGE_LIMIT),
                    Some(5),
                    Vec::new(),
                ))],
            );
            fake.set(
                &spotlight_vulnerabilities_path(Some("dup-tok-2")),
                vec![Page::ok(after_page(
                    vec![vuln_json(
                        "v-dup",
                        Some("aid-1"),
                        "open",
                        Some(now - Duration::days(2)),
                        Some(now - Duration::hours(1)),
                        "CVE-2026-0202",
                        Some("No"),
                    )],
                    Some("dup-tok-3"),
                    Some(SPOTLIGHT_PAGE_LIMIT),
                    Some(5),
                    Vec::new(),
                ))],
            );
            let (_dir, secret) = secret_file();
            let config = Config::fixture_with_backoff(
                WORKSPACE,
                fake.origin.clone(),
                CLIENT_ID,
                secret,
                FAST_BACKOFF,
            );
            let collected = observe_all(
                &config,
                None,
                &rule_settings(spotlight_settings.clone()),
                deadline(),
            )
            .await;
            assert_eq!(
                collected.receipt.inputs.spotlight_vulnerabilities_error,
                Some(SourceError::PaginationGap)
            );
            assert_eq!(
                fake.hits(&spotlight_vulnerabilities_path(Some("dup-tok-3"))),
                0
            );
            let (assessment, _, _) = verify_portable_result(
                &collected.receipt.inputs,
                &spotlight_settings,
                collected.started_at,
            );
            assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
            assert_eq!(
                assessment.coverage_reasons,
                vec![CoverageReason::PaginationGap]
            );
        }
    }

    #[tokio::test]
    async fn spotlight_bounded_queries_drop_cve_facet_bound_closed_probe_and_compact_receipt() {
        let now = Utc::now();
        let open_path = spotlight_vulnerabilities_path(None);
        let closed_path = spotlight_closed_probe_path();
        assert!(!open_path.contains("facet=cve"));
        assert!(!closed_path.contains("facet=cve"));
        assert!(open_path.contains("facet=host_info"));
        assert!(closed_path.contains("facet=host_info"));
        assert!(!open_path.contains("expired"));
        assert!(!closed_path.contains("expired"));

        let run_case = |device_exposure: &str| {
            let open_path = open_path.clone();
            let closed_path = closed_path.clone();
            let device_exposure = device_exposure.to_owned();
            async move {
                let fake = FakeFalcon::start().await;
                fake.serve_extra_endpoints_empty();

                let mut edge_host = host_json(
                    "aid-edge-no-open",
                    "edge-clean.example",
                    Some(now - Duration::hours(48)),
                    Some("no"),
                    &[],
                    &[],
                );
                edge_host["internet_exposure"] = json!(device_exposure);

                fake.set(
                    HOSTS_FIRST_PAGE,
                    vec![Page::ok(hosts_page(
                        vec![
                            host_json(
                                "aid-1",
                                "srv-1.example",
                                Some(now - Duration::hours(1)),
                                Some("no"),
                                &[],
                                &[],
                            ),
                            host_json(
                                "aid-2",
                                "srv-2.example",
                                Some(now - Duration::hours(1)),
                                Some("no"),
                                &[],
                                &[],
                            ),
                            host_json(
                                "aid-3",
                                "srv-3.example",
                                Some(now - Duration::hours(1)),
                                Some("no"),
                                &[],
                                &[],
                            ),
                            edge_host,
                        ],
                        None,
                        None,
                        Some(4),
                        Vec::new(),
                    ))],
                );

                let open_vulns: Vec<Value> = (0..250usize)
                    .map(|idx| {
                        let aid = format!("aid-{}", (idx % 3) + 1);
                        vuln_json(
                            &format!("v-open-{idx:04}"),
                            Some(&aid),
                            if idx.is_multiple_of(2) {
                                "open"
                            } else {
                                "reopen"
                            },
                            Some(now - Duration::days(10)),
                            Some(now - Duration::days(5)),
                            "CVE-2026-0300",
                            Some("No"),
                        )
                    })
                    .collect();
                fake.set(
                    &open_path,
                    vec![Page::ok(after_page(
                        open_vulns,
                        None,
                        Some(SPOTLIGHT_PAGE_LIMIT),
                        Some(250),
                        Vec::new(),
                    ))],
                );
                fake.set(
                    &closed_path,
                    vec![Page::ok(after_page(
                        vec![vuln_json(
                            "v-closed-newest",
                            Some("aid-1"),
                            "closed",
                            Some(now - Duration::days(4)),
                            Some(now - Duration::days(3)),
                            "CVE-2026-0301",
                            Some("No"),
                        )],
                        Some("more-closed-history"),
                        Some(SPOTLIGHT_CLOSED_PROBE_LIMIT),
                        Some(100_000),
                        Vec::new(),
                    ))],
                );

                let (_dir, secret) = secret_file();
                let config = Config::fixture_with_backoff(
                    WORKSPACE,
                    fake.origin.clone(),
                    CLIENT_ID,
                    secret,
                    FAST_BACKOFF,
                );
                let settings = settings_with(Some(7), None, None, None, None);
                let collected =
                    observe_all(&config, None, &rule_settings(settings), deadline()).await;
                (fake, collected)
            }
        };

        // 1. Device-level `internet_exposure = "Yes"` on a host with 0 open vulns (and closed
        //    vulns past the 100-item probe) is preserved and fails the 24h cadence at 48h.
        let (fake_yes, collected_yes) = run_case("Yes").await;
        assert_eq!(fake_yes.hits(&open_path), 1);
        assert_eq!(fake_yes.hits(&closed_path), 1);
        assert_eq!(
            collected_yes.receipt.inputs.spotlight_vulnerabilities_error,
            None
        );
        assert!(
            collected_yes
                .receipt
                .inputs
                .spotlight_vulnerabilities
                .is_empty()
        );
        assert!(collected_yes.receipt.inputs.has_spotlight_records());
        let summary = collected_yes
            .receipt
            .inputs
            .spotlight_summary
            .as_ref()
            .expect("compact SpotlightSummary stored");
        assert_eq!(summary.evaluated_records, 251);
        assert_eq!(summary.open_records, 250);
        assert_eq!(summary.closed_records, 1);
        assert_eq!(summary.host_exposures.len(), 3);

        let default_7d = settings_with(Some(7), None, None, None, None);
        let (a_yes, _, _) = verify_portable_result(
            &collected_yes.receipt.inputs,
            &default_7d,
            collected_yes.started_at,
        );
        assert_eq!(a_yes.outcome, Outcome::Failed);
        assert_eq!(a_yes.internet_facing_hosts, 1);
        assert_eq!(a_yes.stale_hosts, 1);

        // Lossless offline replay of the compact receipt with relaxed host cadence toggles
        // Passed <-> Failed purely by changing max_evaluation_age_days (7d vs 1d).
        let relaxed_7d = settings_with(Some(7), Some(72), None, None, None);
        let relaxed_1d = settings_with(Some(1), Some(72), None, None, None);
        assert_eq!(
            collected_yes
                .receipt
                .replay_rule(RULE_ID, Some(&relaxed_7d)),
            Some(Outcome::Passed)
        );
        assert_eq!(
            collected_yes
                .receipt
                .replay_rule(RULE_ID, Some(&relaxed_1d)),
            Some(Outcome::Failed)
        );

        // 2. Device-level `internet_exposure = "Pending"` on a host with 0 open vulns yields
        //    InsufficientEvidence (ExposureUnknown), never downgraded to 14d Internal.
        let (_, collected_pending) = run_case("Pending").await;
        let (a_pending, _, _) = verify_portable_result(
            &collected_pending.receipt.inputs,
            &default_7d,
            collected_pending.started_at,
        );
        assert_eq!(a_pending.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_pending.unknown_exposure_hosts, 1);
        let edge = a_pending
            .hosts
            .iter()
            .find(|h| h.device_id == "aid-edge-no-open")
            .unwrap();
        assert_eq!(edge.exposure, HostExposure::Unknown);
        assert_eq!(edge.standing, HostStanding::ExposureUnknown);
    }

    #[test]
    fn spotlight_unknown_status_fails_closed_and_expired_never_proves_active_scan() {
        let now = Utc::now();
        let settings = settings_with(Some(7), None, None, None, None);

        // 1. Missing or unrecognized Spotlight status with fresh updated_timestamp fails closed
        //    (InsufficientEvidence, never Passed).
        for bad_status in [None, Some(""), Some("suppressed")] {
            let mut inputs = Inputs::empty(now);
            inputs.hosts = vec![make_host(
                "aid-1",
                Some(now - Duration::hours(1)),
                Some("no"),
                &[],
                &[],
            )];
            inputs.spotlight_vulnerabilities = vec![make_vuln(
                "v-unknown-status",
                Some("aid-1"),
                bad_status,
                Some(now - Duration::days(1)),
                Some(now - Duration::hours(1)),
                Some("No"),
            )];
            let (assessment, _, _) = verify_portable_result(&inputs, &settings, now);
            assert_eq!(
                assessment.outcome,
                Outcome::InsufficientEvidence,
                "status={bad_status:?}"
            );
            assert_eq!(assessment.unknown_status_vulnerabilities, 1);
            assert_eq!(
                assessment.spotlight_api_status,
                SpotlightApiStatus::StatusUnknown
            );
        }

        // 2. Unknown-status record still merges `host_info.internet_exposure = "Yes"` so a host
        //    stale at 25h still fails instead of hiding exposure.
        let mut unknown_but_exposed = Inputs::empty(now);
        unknown_but_exposed.hosts = vec![make_host(
            "aid-exposed",
            Some(now - Duration::hours(25)),
            Some("no"),
            &[],
            &[],
        )];
        unknown_but_exposed.spotlight_vulnerabilities = vec![make_vuln(
            "v-unk-exposed",
            Some("aid-exposed"),
            Some("suppressed"),
            Some(now - Duration::days(1)),
            Some(now - Duration::hours(1)),
            Some("Yes"),
        )];
        let (a_exp, _, _) = verify_portable_result(&unknown_but_exposed, &settings, now);
        assert_eq!(a_exp.outcome, Outcome::Failed);
        assert_eq!(a_exp.internet_facing_hosts, 1);
        assert_eq!(a_exp.stale_hosts, 1);

        // 3. Stale open vulnerability (30d > 7d) + fresh `expired` decommissioned-host record
        //    (1h ago) MUST FAIL — `expired` never refreshes newest_updated_timestamp.
        let mut stale_with_expired = Inputs::empty(now);
        stale_with_expired.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(1)),
            Some("no"),
            &[],
            &[],
        )];
        stale_with_expired.spotlight_vulnerabilities = vec![
            make_vuln(
                "v-open-stale",
                Some("aid-1"),
                Some("open"),
                Some(now - Duration::days(40)),
                Some(now - Duration::days(30)),
                Some("No"),
            ),
            make_vuln(
                "v-expired-fresh",
                Some("aid-decommissioned"),
                Some("expired"),
                Some(now - Duration::days(10)),
                Some(now - Duration::hours(1)),
                Some("Yes"),
            ),
        ];
        let (a_stale, _, _) = verify_portable_result(&stale_with_expired, &settings, now);
        assert_eq!(a_stale.outcome, Outcome::Failed);
        assert_eq!(
            a_stale.spotlight_api_status,
            SpotlightApiStatus::StaleEvaluations
        );
        assert_eq!(a_stale.open_vulnerabilities, 1);

        // 4. `expired`-only records (even with fresh updated_timestamp) yield
        //    InsufficientEvidence, never Passed.
        let mut expired_only = Inputs::empty(now);
        expired_only.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(1)),
            Some("no"),
            &[],
            &[],
        )];
        expired_only.spotlight_vulnerabilities = vec![make_vuln(
            "v-expired-only",
            Some("aid-decommissioned"),
            Some("expired"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(1)),
            Some("No"),
        )];
        let (a_expired, _, _) = verify_portable_result(&expired_only, &settings, now);
        assert_eq!(a_expired.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_expired.newest_updated_timestamp, None);
    }

    #[test]
    fn spotlight_pending_and_unknown_internet_exposure_yields_insufficient_evidence() {
        let now = Utc::now();
        let settings = settings_with(Some(7), None, None, None, None);

        // 1. Spotlight host_info.internet_exposure = "Pending" and unrecognized values with
        //    last_seen = 48h ago yield InsufficientEvidence + ExposureUnknown (never downgraded
        //    to 14-day Internal).
        for raw_exposure in ["Pending", "pending", "UnrecognizedExposure"] {
            let mut inputs = Inputs::empty(now);
            inputs.hosts = vec![make_host(
                "aid-pending",
                Some(now - Duration::hours(48)),
                Some("no"),
                &[],
                &[],
            )];
            inputs.spotlight_vulnerabilities = vec![make_vuln(
                "v-1",
                Some("aid-pending"),
                Some("open"),
                Some(now - Duration::days(2)),
                Some(now - Duration::hours(1)),
                Some(raw_exposure),
            )];
            let (assessment, _, _) = verify_portable_result(&inputs, &settings, now);
            assert_eq!(
                assessment.outcome,
                Outcome::InsufficientEvidence,
                "exposure={raw_exposure}"
            );
            assert_eq!(assessment.unknown_exposure_hosts, 1);
            assert_eq!(assessment.hosts[0].exposure, HostExposure::Unknown);
            assert_eq!(assessment.hosts[0].standing, HostStanding::ExposureUnknown);
        }

        // 2. Host-level `device.internet_exposure = "Pending"` / `"Yes"` with 0 matching Spotlight
        //    vulns preserves exposure (InsufficientEvidence for Pending, Failed for Yes at 48h).
        for (device_exp, expected_outcome, expected_standing) in [
            (
                "Pending",
                Outcome::InsufficientEvidence,
                HostStanding::ExposureUnknown,
            ),
            ("Yes", Outcome::Failed, HostStanding::Stale),
        ] {
            let mut inputs = Inputs::empty(now);
            let mut host = make_host(
                "aid-dev-exp",
                Some(now - Duration::hours(48)),
                Some("no"),
                &[],
                &[],
            );
            host.internet_exposure = Some(device_exp.to_owned());
            inputs.hosts = vec![host];
            inputs.spotlight_vulnerabilities = vec![make_vuln(
                "v-other",
                Some("aid-unrelated"),
                Some("closed"),
                Some(now - Duration::days(2)),
                Some(now - Duration::hours(1)),
                Some("No"),
            )];
            let (assessment, _, _) = verify_portable_result(&inputs, &settings, now);
            assert_eq!(assessment.outcome, expected_outcome, "exp={device_exp}");
            assert_eq!(
                assessment.hosts[0].standing, expected_standing,
                "exp={device_exp}"
            );
        }

        // 3. Unknown exposure host that exceeds BOTH internet (24h) and internal (14d) cadences
        //    definitely fails (Stale -> Failed).
        let mut stale_unknown = Inputs::empty(now);
        stale_unknown.hosts = vec![make_host(
            "aid-stale-pending",
            Some(now - Duration::days(20)),
            Some("no"),
            &[],
            &[],
        )];
        stale_unknown.spotlight_vulnerabilities = vec![make_vuln(
            "v-1",
            Some("aid-stale-pending"),
            Some("open"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(1)),
            Some("Pending"),
        )];
        let (a_stale, _, _) = verify_portable_result(&stale_unknown, &settings, now);
        assert_eq!(a_stale.outcome, Outcome::Failed);
        assert_eq!(a_stale.hosts[0].exposure, HostExposure::Unknown);
        assert_eq!(a_stale.hosts[0].standing, HostStanding::Stale);

        // 4. Operator group/tag selector still classifies host as InternetFacing even when
        //    Spotlight reports "Pending".
        let mut selector_inputs = Inputs::empty(now);
        selector_inputs.hosts = vec![make_host(
            "aid-dmz",
            Some(now - Duration::hours(12)),
            Some("no"),
            &["GRP-DMZ"],
            &[],
        )];
        selector_inputs.spotlight_vulnerabilities = vec![make_vuln(
            "v-1",
            Some("aid-dmz"),
            Some("open"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(1)),
            Some("Pending"),
        )];
        let group_settings = settings_with(Some(7), None, None, Some(vec!["grp-dmz"]), None);
        let (a_sel, _, _) = verify_portable_result(&selector_inputs, &group_settings, now);
        assert_eq!(a_sel.outcome, Outcome::Passed);
        assert_eq!(a_sel.hosts[0].exposure, HostExposure::InternetFacing);
        assert_eq!(a_sel.hosts[0].standing, HostStanding::Healthy);
    }

    #[test]
    fn far_future_timestamps_do_not_mask_stale_fleets_scans_or_evaluations() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let far_future = Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0).unwrap();
        let settings = settings_with(Some(7), None, None, None, None);

        // 1. Existential Spotlight evaluation check: stale open vuln (45d) + corrupt 2099 open
        //    vuln yields InsufficientEvidence (never Passed).
        let mut future_eval = Inputs::empty(now);
        future_eval.hosts = vec![make_host(
            "aid-1",
            Some(now - Duration::hours(1)),
            Some("no"),
            &[],
            &[],
        )];
        future_eval.spotlight_vulnerabilities = vec![
            make_vuln(
                "v-stale",
                Some("aid-1"),
                Some("open"),
                Some(now - Duration::days(50)),
                Some(now - Duration::days(45)),
                Some("No"),
            ),
            make_vuln(
                "v-future",
                Some("aid-1"),
                Some("open"),
                Some(now - Duration::days(2)),
                Some(far_future),
                Some("No"),
            ),
        ];
        let (a_eval, _, _) = verify_portable_result(&future_eval, &settings, now);
        assert_eq!(a_eval.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_eval.future_timestamp_vulnerabilities, 1);
        assert_eq!(
            a_eval.spotlight_api_status,
            SpotlightApiStatus::FutureTimestamps
        );

        // 2. Stored SpotlightSummary carrying a tampered 2099 timestamp is caught by evaluate().
        let mut tampered_summary = Inputs::empty(now);
        tampered_summary.hosts = future_eval.hosts.clone();
        tampered_summary.spotlight_summary = Some(SpotlightSummary {
            evaluated_records: 1,
            open_records: 1,
            closed_records: 0,
            expired_records: 0,
            unknown_status_records: 0,
            future_timestamp_records: 0,
            newest_updated_timestamp: Some(far_future),
            newest_created_timestamp: Some(now - Duration::days(1)),
            host_exposures: Vec::new(),
        });
        let (a_tampered_summary, _, _) = verify_portable_result(&tampered_summary, &settings, now);
        assert_eq!(a_tampered_summary.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_tampered_summary.future_timestamp_vulnerabilities, 1);
        assert_eq!(a_tampered_summary.newest_updated_timestamp, None);

        // 3. Universal host check: healthy host + 2099 host yields InsufficientEvidence.
        let fresh_vuln = make_vuln(
            "v-fresh",
            Some("aid-healthy"),
            Some("open"),
            Some(now - Duration::days(2)),
            Some(now - Duration::hours(1)),
            Some("No"),
        );
        let mut healthy_plus_future = Inputs::empty(now);
        healthy_plus_future.hosts = vec![
            make_host(
                "aid-healthy",
                Some(now - Duration::hours(1)),
                Some("no"),
                &[],
                &[],
            ),
            make_host("aid-future", Some(far_future), Some("no"), &[], &[]),
        ];
        healthy_plus_future.spotlight_vulnerabilities = vec![fresh_vuln.clone()];
        let (a_hf, _, _) = verify_portable_result(&healthy_plus_future, &settings, now);
        assert_eq!(a_hf.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_hf.hosts_future_last_seen, 1);
        let future_host = a_hf
            .hosts
            .iter()
            .find(|h| h.device_id == "aid-future")
            .unwrap();
        assert_eq!(future_host.standing, HostStanding::FutureLastSeen);

        // 4. Universal host check: stale 45d host + 2099 host yields Failed (definite host
        //    staleness takes precedence).
        let mut stale_plus_future = Inputs::empty(now);
        stale_plus_future.hosts = vec![
            make_host(
                "aid-stale",
                Some(now - Duration::days(45)),
                Some("no"),
                &[],
                &[],
            ),
            make_host("aid-future", Some(far_future), Some("no"), &[], &[]),
        ];
        stale_plus_future.spotlight_vulnerabilities = vec![fresh_vuln];
        let (a_sf, _, _) = verify_portable_result(&stale_plus_future, &settings, now);
        assert_eq!(a_sf.outcome, Outcome::Failed);
        assert_eq!(a_sf.stale_hosts, 1);
        assert_eq!(a_sf.hosts_future_last_seen, 1);

        // 5. Small +2 min NTP skew still passes.
        let mut skew_ok = Inputs::empty(now);
        skew_ok.hosts = vec![make_host(
            "aid-skew",
            Some(now + MAX_CLOCK_SKEW),
            Some("no"),
            &[],
            &[],
        )];
        skew_ok.spotlight_vulnerabilities = vec![make_vuln(
            "v-skew",
            Some("aid-skew"),
            Some("open"),
            Some(now - Duration::days(1)),
            Some(now + MAX_CLOCK_SKEW),
            Some("No"),
        )];
        let (a_skew, _, _) = verify_portable_result(&skew_ok, &settings, now);
        assert_eq!(a_skew.outcome, Outcome::Passed);

        // 6. Portable replay rejects tampered JudgedInputs containing future timestamps.
        let base = JudgedInputs {
            judged: true,
            total_hosts: 1,
            internal_hosts_with_last_seen: 1,
            oldest_internal_last_seen: Some(now - Duration::hours(1)),
            evaluated_vulnerabilities: 1,
            open_vulnerabilities: 1,
            newest_updated_timestamp: Some(now - Duration::hours(1)),
            newest_created_timestamp: Some(now - Duration::days(1)),
            ..JudgedInputs::default()
        };
        assert!(base.consistent(now));

        let mut bad_eval = base.clone();
        bad_eval.newest_updated_timestamp = Some(far_future);
        assert!(!bad_eval.consistent(now));
        let bad_eval_json = serde_json::to_value(&bad_eval).unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: settings.clone(),
                judged: &bad_eval_json,
                finished_at: now,
            }),
            None
        );

        let mut bad_host = base;
        bad_host.oldest_internal_last_seen = Some(far_future);
        assert!(!bad_host.consistent(now));
        let bad_host_json = serde_json::to_value(&bad_host).unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings,
                judged: &bad_host_json,
                finished_at: now,
            }),
            None
        );
    }

    #[tokio::test]
    async fn spotlight_deserializes_swagger_host_info_platform_field() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host_json(
                    "aid-linux-1",
                    "srv-1",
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
                vec![json!({
                    "id": "v-platform-1",
                    "aid": "aid-linux-1",
                    "status": "open",
                    "created_timestamp": (now - Duration::days(2)).to_rfc3339(),
                    "updated_timestamp": (now - Duration::hours(1)).to_rfc3339(),
                    "host_info": {
                        "hostname": "srv-1",
                        "platform": "Linux",
                        "internet_exposure": "No",
                    }
                })],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(1),
                Vec::new(),
            ))],
        );

        let (_dir, secret) = secret_file();
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            secret,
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

        let summary = collected
            .receipt
            .inputs
            .spotlight_summary
            .as_ref()
            .expect("SpotlightSummary recorded");
        assert_eq!(summary.host_exposures.len(), 1);
        assert_eq!(
            summary.host_exposures[0].aid.as_deref(),
            Some("aid-linux-1")
        );
        assert_eq!(summary.host_exposures[0].hostname.as_deref(), Some("srv-1"));
        assert_eq!(summary.host_exposures[0].platform.as_deref(), Some("Linux"));
        let (assessment, _, _) = verify_portable_result(
            &collected.receipt.inputs,
            &spotlight_settings,
            collected.started_at,
        );
        assert_eq!(assessment.outcome, Outcome::Passed);
    }
}
