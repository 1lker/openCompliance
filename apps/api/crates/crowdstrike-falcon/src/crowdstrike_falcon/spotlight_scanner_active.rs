//! CrowdStrike Falcon Spotlight active vulnerability scanner rule (`IAN-510`, `ISM-1808`).
//!
//! Evaluates active Falcon hosts (`GET /devices/combined/devices/v1`: `last_seen`,
//! `reduced_functionality_mode`, `groups`, `tags`) alongside Falcon Spotlight vulnerability
//! evaluations (`GET /spotlight/combined/vulnerabilities/v1`: `updated_timestamp`,
//! `created_timestamp`, `status`, `cve`, `host_info`). Every run stores full structured evidence
//! in the database receipt and attaches compact `O(1)` [`JudgedInputs`] plus recorded settings to
//! [`CheckResult`] so both [`RuleReceipt::replay_recorded`] and portable check replay reproduce
//! the exact outcome offline.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Host, Inputs, Outcome, SOURCE, SourceError,
    SpotlightVulnerability, VULNERABILITIES_SCOPE, coverage_reason, latest_by_id, rebuilt_coverage,
    source_error_detail, when,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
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
        checks: "Reads active Falcon hosts (last_seen, reduced_functionality_mode, groups, tags) from GET /devices/combined/devices/v1 and Falcon Spotlight vulnerability evaluations (updated_timestamp, created_timestamp, status, cve, host_info) from GET /spotlight/combined/vulnerabilities/v1. Partial coverage: Falcon Spotlight is a cloud-managed zero-scan vulnerability engine with no local database file and no public standalone vulnerability-database version endpoint, covering Falcon-sensor hosts only.",
        passes_when: "Both host and Spotlight listings completed in full, required settings are configured, at least one active Falcon host and at least one Spotlight vulnerability record exist, every host has reduced_functionality_mode != yes and last_seen within its cadence (internet_facing_max_seen_hours for internet-facing hosts, internal_max_seen_days for internal hosts), and the newest Spotlight updated_timestamp is within max_evaluation_age_days.",
        fails_when: "Listings completed in full, required settings are configured, active hosts and Spotlight records exist, and any host is in reduced_functionality_mode = yes or stale beyond its cadence, or Spotlight evaluations are older than max_evaluation_age_days while open or reopened vulnerabilities exist.",
        insufficient_when: "Hosts: READ or Vulnerabilities: READ is missing, Falcon Spotlight is unlicensed (HTTP 403), credentials are refused or expired (HTTP 401), HTTP 429 exceeded retries, pagination truncated, zero active hosts or zero historical/open Spotlight records were returned (making activation indistinguishable), required settings are unset, host last_seen or reduced_functionality_mode is unknown, or Spotlight evaluations are stale or missing updated_timestamp with zero open vulnerabilities.",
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
}

impl HostExposure {
    fn as_label(self) -> &'static str {
        match self {
            Self::InternetFacing => "internet-facing",
            Self::Internal => "internal",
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
    pub evaluated_vulnerabilities: u32,
    pub open_vulnerabilities: u32,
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
    pub hosts_missing_last_seen: u32,
    pub hosts_unknown_rfm: u32,
    pub evaluated_vulnerabilities: u32,
    pub open_vulnerabilities: u32,
    pub newest_updated_timestamp: Option<DateTime<Utc>>,
    pub newest_created_timestamp: Option<DateTime<Utc>>,
}

impl JudgedInputs {
    /// Checks structural consistency and overflow safety using checked arithmetic.
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.total_hosts == 0
                && self.rfm_hosts == 0
                && self.internet_facing_hosts_with_last_seen == 0
                && self.oldest_internet_facing_last_seen.is_none()
                && self.internal_hosts_with_last_seen == 0
                && self.oldest_internal_last_seen.is_none()
                && self.hosts_missing_last_seen == 0
                && self.hosts_unknown_rfm == 0
                && self.evaluated_vulnerabilities == 0
                && self.open_vulnerabilities == 0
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
        let Some(non_rfm_hosts) = self
            .internet_facing_hosts_with_last_seen
            .checked_add(self.internal_hosts_with_last_seen)
            .and_then(|count| count.checked_add(self.hosts_missing_last_seen))
        else {
            return false;
        };
        if self.hosts_unknown_rfm > non_rfm_hosts {
            return false;
        }
        if non_rfm_hosts.checked_add(self.rfm_hosts) != Some(self.total_hosts) {
            return false;
        }
        if self.open_vulnerabilities > self.evaluated_vulnerabilities {
            return false;
        }
        if self.evaluated_vulnerabilities == 0
            && (self.newest_updated_timestamp.is_some() || self.newest_created_timestamp.is_some())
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
        if !self.consistent() {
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
        let host_failed = self.rfm_hosts > 0 || internet_stale || internal_stale;
        let host_undecided = self.hosts_missing_last_seen > 0 || self.hosts_unknown_rfm > 0;

        let (spotlight_failed, spotlight_undecided) = match self.newest_updated_timestamp {
            None => (false, true),
            Some(newest) if observed_at - newest <= eval_window => (false, false),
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

fn is_open_vulnerability(status: Option<&str>) -> bool {
    matches!(
        status.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("open" | "reopen")
    )
}

fn spotlight_exposed_hosts(
    vulnerabilities: &[&SpotlightVulnerability],
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut aids = BTreeSet::new();
    let mut hostnames = BTreeSet::new();
    for vuln in vulnerabilities {
        let exposed = vuln
            .internet_exposure
            .as_deref()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("yes"));
        if !exposed {
            continue;
        }
        if let Some(aid) = vuln
            .aid
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
        {
            aids.insert(aid);
        } else if let Some(hostname) = vuln
            .hostname
            .as_deref()
            .and_then(device_roster::normalize_hostname)
        {
            hostnames.insert(hostname);
        }
    }
    (aids, hostnames)
}

fn host_exposure(
    host: &Host,
    configured_groups: &BTreeSet<String>,
    configured_tags: &BTreeSet<String>,
    exposed_aids: &BTreeSet<String>,
    exposed_hostnames: &BTreeSet<String>,
) -> HostExposure {
    let group_match = host
        .groups
        .iter()
        .any(|group| configured_groups.contains(&group.trim().to_ascii_lowercase()));
    let tag_match = host
        .tags
        .iter()
        .any(|tag| configured_tags.contains(&tag.trim().to_ascii_lowercase()));
    let aid_match = exposed_aids.contains(&host.device_id.trim().to_ascii_lowercase());
    let hostname_match = host
        .hostname
        .as_deref()
        .and_then(device_roster::normalize_hostname)
        .is_some_and(|hostname| exposed_hostnames.contains(&hostname));
    if group_match || tag_match || aid_match || hostname_match {
        HostExposure::InternetFacing
    } else {
        HostExposure::Internal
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
        let observed_any = !inputs.hosts.is_empty() || !inputs.spotlight_vulnerabilities.is_empty();
        let mut coverage = Coverage::complete();
        if let Some(error) = inputs.hosts_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        if let Some(error) = inputs.spotlight_vulnerabilities_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
        }
        let spotlight_api_status = match inputs.spotlight_vulnerabilities_error {
            Some(error) => SpotlightApiStatus::Error { error },
            None if inputs.spotlight_vulnerabilities.is_empty() => SpotlightApiStatus::NoRecords,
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
                evaluated_vulnerabilities: 0,
                open_vulnerabilities: 0,
                newest_updated_timestamp: None,
                newest_created_timestamp: None,
                hosts: Vec::new(),
            },
            JudgedInputs::default(),
        );
    }

    let hosts = latest_by_id(&inputs.hosts, |host| host.device_id.trim());
    let vulnerabilities = latest_by_id(&inputs.spotlight_vulnerabilities, |vuln| vuln.id.trim());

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
    let (exposed_aids, exposed_hostnames) = spotlight_exposed_hosts(&vulnerabilities);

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
        ..JudgedInputs::default()
    };

    let mut overflow = false;
    for vuln in &vulnerabilities {
        if !checked_inc(&mut judged.evaluated_vulnerabilities) {
            overflow = true;
            break;
        }
        if is_open_vulnerability(vuln.status.as_deref())
            && !checked_inc(&mut judged.open_vulnerabilities)
        {
            overflow = true;
            break;
        }
        if let Some(updated) = vuln.updated_timestamp {
            judged.newest_updated_timestamp = Some(
                judged
                    .newest_updated_timestamp
                    .map_or(updated, |newest| newest.max(updated)),
            );
        }
        if let Some(created) = vuln.created_timestamp {
            judged.newest_created_timestamp = Some(
                judged
                    .newest_created_timestamp
                    .map_or(created, |newest| newest.max(created)),
            );
        }
    }

    let mut host_evaluations = Vec::with_capacity(hosts.len());
    let mut healthy_hosts = 0u32;
    let mut reduced_functionality_hosts = 0u32;
    let mut stale_hosts = 0u32;
    let mut undecided_hosts = 0u32;
    let mut internet_facing_hosts = 0u32;
    let mut internal_hosts = 0u32;

    for host in &hosts {
        if !checked_inc(&mut judged.total_hosts) {
            overflow = true;
            break;
        }
        let exposure = host_exposure(
            host,
            &configured_groups,
            &configured_tags,
            &exposed_aids,
            &exposed_hostnames,
        );
        let exposure_counter = match exposure {
            HostExposure::InternetFacing => &mut internet_facing_hosts,
            HostExposure::Internal => &mut internal_hosts,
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
                evaluated_vulnerabilities: 0,
                open_vulnerabilities: 0,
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
            None => SpotlightApiStatus::TimestampUnknown,
            Some(newest) if inputs.observed_at - newest <= window => SpotlightApiStatus::Active,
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
            evaluated_vulnerabilities: judged.evaluated_vulnerabilities,
            open_vulnerabilities: judged.open_vulnerabilities,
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
        .filter(JudgedInputs::consistent)?;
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
    let newest_updated = when(assessment.newest_updated_timestamp);
    let newest_created = when(assessment.newest_created_timestamp);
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
            "Spotlight API returned {} vulnerability records ({} open/reopened), but none carried a usable updated_timestamp (newest created {newest_created}), so evaluation freshness cannot be judged.",
            assessment.evaluated_vulnerabilities, assessment.open_vulnerabilities,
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
            when(host.last_seen),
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
            "{} active Falcon hosts ({} internet-facing, {} internal): {} healthy, {} reduced functionality mode, {} stale beyond cadence, {} undecided.",
            assessment.total_hosts,
            assessment.internet_facing_hosts,
            assessment.internal_hosts,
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
            HostStanding::LastSeenUnknown | HostStanding::RfmUnknown | HostStanding::NotDecided => {
                1
            }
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
    use open_compliance_google_workspace::portable::digest;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        connector_contract::health::HealthState,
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
                "platform_name": "Linux",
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
                vec![
                    vuln_json(
                        "vuln-1",
                        Some("aid-web-1"),
                        "open",
                        Some(created_older),
                        Some(updated_recent),
                        "CVE-2026-0001",
                        Some("Yes"),
                    ),
                    vuln_json(
                        "vuln-2",
                        Some("aid-app-3"),
                        "closed",
                        Some(created_newer),
                        Some(updated_newer),
                        "CVE-2026-0002",
                        Some("No"),
                    ),
                ],
                None,
                Some(SPOTLIGHT_PAGE_LIMIT),
                Some(2),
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
                Some(2),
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
                Some(2),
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
        assert!(!overflow.consistent());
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
        assert!(!sum_mismatch.consistent());

        // Missing oldest timestamp when host count > 0.
        let missing_oldest = JudgedInputs {
            judged: true,
            total_hosts: 1,
            internal_hosts_with_last_seen: 1,
            oldest_internal_last_seen: None,
            ..JudgedInputs::default()
        };
        assert!(!missing_oldest.consistent());

        // open_vulnerabilities > evaluated_vulnerabilities.
        let bad_vuln_counts = JudgedInputs {
            judged: true,
            evaluated_vulnerabilities: 1,
            open_vulnerabilities: 2,
            ..JudgedInputs::default()
        };
        assert!(!bad_vuln_counts.consistent());

        // evaluated_vulnerabilities == 0 with non-null newest_updated_timestamp.
        let phantom_ts = JudgedInputs {
            judged: true,
            evaluated_vulnerabilities: 0,
            newest_updated_timestamp: Some(now),
            ..JudgedInputs::default()
        };
        assert!(!phantom_ts.consistent());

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
}
