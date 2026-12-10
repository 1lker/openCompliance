//! CrowdStrike Falcon EDR telemetry coverage rule for workstations and servers
//! (`IAN-508`, `ISM-0109`, `ISM-1906`, `ISM-1907`).
//!
//! Evaluates Falcon hosts from `GET /devices/combined/devices/v1` (`Hosts: READ`), segmented by
//! `product_type_desc` (`Workstation` -> `ISM-0109`; `Server`/`Domain Controller` ->
//! `ISM-1906`/`ISM-1907` via operator-configured Falcon host groups/tags, never `external_ip`),
//! optionally joined against the workspace's active MDM device roster.
//!
//! Every run stores full per-host and unmatched MDM evidence in its receipt and attaches compact
//! `O(1)` `JudgedInputs` + operator `Settings` to its portable `CheckResult` so both
//! [`RuleReceipt::replay`] and [`JUDGE`] reproduce the exact outcome offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::rules::{
    COLLECTOR_VERSION, HOSTS_SCOPE, Host, Inputs, MAX_CLOCK_SKEW, MatchedBy, Outcome, SOURCE,
    SourceError, coverage_reason, latest_by_id, rebuilt_coverage, source_error_detail,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
    },
    device_roster::{self, Platform},
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

pub const RULE_ID: &str = "crowdstrike-falcon-edr-telemetry-coverage";
pub const RULE_VERSION: &str = "crowdstrike-falcon-edr-telemetry-coverage@1";
pub const SCOPES: [&str; 1] = [HOSTS_SCOPE];

pub const MAX_LAST_SEEN_STALENESS_HOURS: Parameter = Parameter {
    key: "max_last_seen_staleness_hours",
    label: "Maximum last-seen staleness (hours)",
    description: "Maximum age in whole hours since a Falcon host's last_seen timestamp for EDR telemetry to count as current.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "positive whole hours",
    ignore_case: false,
};

pub const FALCON_INSIGHT_XDR_CONFIRMED: Parameter = Parameter {
    key: "falcon_insight_xdr_confirmed",
    label: "Falcon Insight XDR entitlement confirmed",
    description: "Operator confirmation that the CrowdStrike Falcon tenant holds an active Falcon Insight XDR telemetry entitlement.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const INTERNET_FACING_HOST_GROUPS: Parameter = Parameter {
    key: "internet_facing_host_groups",
    label: "Internet-facing host groups",
    description: "CrowdStrike Falcon host group IDs identifying internet-facing servers (ISM-1906); confirm none if no servers are internet-facing.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host group ID",
    ignore_case: true,
};

pub const INTERNET_FACING_HOST_TAGS: Parameter = Parameter {
    key: "internet_facing_host_tags",
    label: "Internet-facing host tags",
    description: "CrowdStrike Falcon host tags identifying internet-facing servers (ISM-1906); confirm none if no servers are internet-facing.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "Falcon host tag (for example FalconGroupingTags/internet-facing)",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_LAST_SEEN_STALENESS_HOURS,
        FALCON_INSIGHT_XDR_CONFIRMED,
        INTERNET_FACING_HOST_GROUPS,
        INTERNET_FACING_HOST_TAGS,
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
        key: FALCON_INSIGHT_XDR_CONFIRMED.key,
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
    title: "Managed workstations and servers stream healthy EDR telemetry to CrowdStrike Falcon",
    statement: "Every in-scope workstation and server must run a healthy CrowdStrike Falcon sensor not in reduced functionality mode with last_seen within the operator's staleness limit.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "CrowdStrike Falcon hosts (GET /devices/combined/devices/v1) segmented by product_type_desc and operator exposure groups/tags, optionally joined with the workspace's recorded MDM device roster for workstations; servers are evaluated from enrolled Falcon hosts only and are not reconciled against an external cloud or server inventory.",
    how_to_fix: "Install or repair the CrowdStrike Falcon sensor on missing, stale, or reduced-functionality workstations and servers, grant Hosts: READ, confirm Falcon Insight XDR entitlement and settings on this test's Settings page, and run again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Evaluates Falcon hosts segmented into workstations (ISM-0109), internet-facing servers (ISM-1906), and non-internet-facing servers (ISM-1907) using product_type_desc and operator-configured host groups/tags (never external_ip), optionally joined with the workspace's active MDM device roster for workstations (servers are evaluated from enrolled Falcon hosts only), for sensor presence, reduced_functionality_mode, and last_seen recency.",
        passes_when: "Hosts (and any active MDM device roster) were read in full, at least one workstation or server is in scope, staleness limit, Falcon Insight XDR entitlement, and (when servers exist) server exposure selectors are confirmed, and every in-scope workstation and server matches a Falcon host with reduced_functionality_mode = \"no\" and non-future last_seen within the operator staleness window.",
        fails_when: "Hosts (and any active MDM device roster) were read in full, required settings and Falcon Insight XDR entitlement are confirmed, and any in-scope MDM workstation is absent from Falcon or any in-scope Falcon workstation or server reports reduced_functionality_mode = \"yes\" or exceeds the last_seen staleness window.",
        insufficient_when: "Hosts: READ is denied (403), credentials fail (401), HTTP 429 exceeds the retry budget, host pagination stops before meta.pagination.total or returns invalid metadata, an active MDM device roster is incomplete, max_last_seen_staleness_hours is unset, falcon_insight_xdr_confirmed is unset or false, servers exist while both internet_facing_host_groups and internet_facing_host_tags are unset, any in-scope asset has unknown product_type_desc, reduced_functionality_mode, missing or future last_seen, platform, match key, or ambiguous MDM join, or zero assets are in scope.",
    }],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_edr,
};

fn normalize_selectors(names: Vec<String>) -> Vec<String> {
    names
        .into_iter()
        .filter_map(|name| {
            let trimmed = name.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalized_selector_set(values: Option<&[String]>) -> BTreeSet<String> {
    values
        .unwrap_or(&[])
        .iter()
        .filter_map(|value| {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
        })
        .collect()
}

/// Operator settings resolved for [`PARAMETERS`]. All parameters start unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub max_last_seen_staleness_hours: Option<u32>,
    pub falcon_insight_xdr_confirmed: Option<bool>,
    pub internet_facing_host_groups: Option<Vec<String>>,
    pub internet_facing_host_tags: Option<Vec<String>>,
}

impl Parameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            max_last_seen_staleness_hours: test_settings::parse_hours_setting(
                settings,
                MAX_LAST_SEEN_STALENESS_HOURS.key,
            ),
            falcon_insight_xdr_confirmed: test_settings::parse_bool_setting(
                settings,
                FALCON_INSIGHT_XDR_CONFIRMED.key,
            ),
            internet_facing_host_groups: settings
                .names(INTERNET_FACING_HOST_GROUPS.key)
                .map(normalize_selectors),
            internet_facing_host_tags: settings
                .names(INTERNET_FACING_HOST_TAGS.key)
                .map(normalize_selectors),
        }
    }

    fn exposure_confirmed(&self) -> bool {
        self.internet_facing_host_groups.is_some() || self.internet_facing_host_tags.is_some()
    }

    fn has_exposure_selectors(&self) -> bool {
        self.internet_facing_host_groups
            .as_deref()
            .is_some_and(|groups| !groups.is_empty())
            || self
                .internet_facing_host_tags
                .as_deref()
                .is_some_and(|tags| !tags.is_empty())
    }
}

/// Asset segment derived from Falcon `product_type_desc` and operator host groups/tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSegment {
    /// `product_type_desc == "Workstation"` (`ISM-0109`).
    Workstation,
    /// `product_type_desc` in `{"Server", "Domain Controller"}` matching operator-configured
    /// internet-facing host groups or tags (`ISM-1906`).
    InternetFacingServer,
    /// `product_type_desc` in `{"Server", "Domain Controller"}` outside configured internet-facing
    /// groups/tags once exposure selectors are confirmed (`ISM-1907`).
    NonInternetFacingServer,
    /// `product_type_desc` in `{"Server", "Domain Controller"}` while both internet-facing group
    /// and tag selectors are unset (`ISM-1906`/`ISM-1907` segmentation undecided).
    UnclassifiedServer,
    /// Missing or unrecognized `product_type_desc` on an in-scope host.
    Unknown,
    /// Non-workstation/non-server sensor type (`Mobile`, `Pod`), out of scope.
    OutOfScope,
}

impl HostSegment {
    fn label(self) -> &'static str {
        match self {
            Self::Workstation => "Workstation (ISM-0109)",
            Self::InternetFacingServer => "Internet-facing server (ISM-1906)",
            Self::NonInternetFacingServer => "Non-internet-facing server (ISM-1907)",
            Self::UnclassifiedServer => "Unclassified server (ISM-1906/ISM-1907)",
            Self::Unknown => "Unknown product type",
            Self::OutOfScope => "Out of scope",
        }
    }
}

/// What the rule established for one Falcon host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStanding {
    /// `reduced_functionality_mode == "no"` and `last_seen` within the operator staleness window.
    Healthy,
    /// `reduced_functionality_mode == "yes"` (fails check).
    ReducedFunctionality,
    /// `last_seen` exceeds `max_last_seen_staleness_hours` (fails check).
    Stale,
    /// Both `reduced_functionality_mode == "yes"` and `last_seen` stale (fails check).
    ReducedFunctionalityAndStale,
    /// `reduced_functionality_mode` is missing or unrecognized.
    RfmUnknown,
    /// `last_seen` timestamp is missing or unparseable.
    LastSeenUnknown,
    /// `product_type_desc` is missing or unrecognized.
    ProductTypeUnknown,
    /// Non-workstation/non-server sensor type (`Mobile`, `Pod`).
    OutOfScope,
    /// Waiting for operator settings or entitlement confirmation.
    NotDecided,
}

impl HostStanding {
    fn is_failing(self) -> bool {
        matches!(
            self,
            Self::ReducedFunctionality | Self::Stale | Self::ReducedFunctionalityAndStale
        )
    }

    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::RfmUnknown | Self::LastSeenUnknown | Self::ProductTypeUnknown | Self::NotDecided
        )
    }
}

/// Per-host telemetry evidence stored in the run's full receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostResult {
    pub device_id: String,
    pub hostname: Option<String>,
    pub serial_number: Option<String>,
    pub platform_name: Option<String>,
    pub product_type_desc: Option<String>,
    pub agent_version: Option<String>,
    pub reduced_functionality_mode: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub status: Option<String>,
    pub groups: Vec<String>,
    pub tags: Vec<String>,
    pub segment: HostSegment,
    pub matched_mdm_device_id: Option<String>,
    pub matched_by: Option<MatchedBy>,
    pub standing: HostStanding,
    pub reason: String,
}

/// Standing of one device from the workspace's active MDM device roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterDeviceStanding {
    /// Matched a Falcon host (evaluated in `hosts`).
    Matched,
    /// Managed computer on the MDM roster has no matching Falcon host (fails check).
    Unmatched,
    /// Multiple Falcon hosts matched, or multiple MDM computers collided on one Falcon host.
    Ambiguous,
    /// Managed computer has neither serial number nor hostname.
    NoMatchKey,
    /// Device platform is unmapped or missing (`Platform::Other`).
    PlatformUnknown,
    /// Non-computer mobile or browser-OS device (iOS, iPadOS, Android, ChromeOS).
    OutOfScope,
}

/// One MDM device whose join against CrowdStrike Falcon was unmatched or undecided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RosterDeviceResult {
    pub device_id: String,
    pub serial_number: Option<String>,
    pub hostname: Option<String>,
    pub platform: Platform,
    pub matched_falcon_device_id: Option<String>,
    pub matched_by: Option<MatchedBy>,
    pub standing: RosterDeviceStanding,
    pub reason: String,
}

/// Full EDR telemetry coverage assessment stored in [`RuleReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Parameter keys that are unset and block deciding.
    pub missing_parameters: Vec<String>,
    /// Resolved value of `falcon_insight_xdr_confirmed`.
    pub xdr_entitlement_confirmed: Option<bool>,
    /// Human-readable label of the active MDM device connector(s), if any.
    pub roster_source: Option<String>,
    /// Whether an active MDM roster was present and read in full.
    pub roster_complete: bool,
    /// Timestamp when CrowdStrike Falcon hosts were read.
    pub observed_at: DateTime<Utc>,
    pub in_scope_hosts: u32,
    pub workstations: u32,
    pub internet_facing_servers: u32,
    pub non_internet_facing_servers: u32,
    pub unclassified_servers: u32,
    pub unknown_product_type_hosts: u32,
    pub healthy_hosts: u32,
    /// Hosts with `reduced_functionality_mode == "yes"` (includes hosts that are also stale).
    pub rfm_failing_hosts: u32,
    /// Hosts whose `last_seen` exceeds `max_last_seen_staleness_hours` (includes RFM hosts).
    pub stale_hosts: u32,
    #[serde(default)]
    pub hosts_future_last_seen: u32,
    pub undecided_hosts: u32,
    pub mdm_in_scope_computers: u32,
    pub mdm_matched_computers: u32,
    pub mdm_unmatched_computers: u32,
    pub mdm_undecided_computers: u32,
    pub hosts: Vec<HostResult>,
    /// In-scope MDM computers absent from CrowdStrike Falcon.
    pub unmatched_mdm_devices: Vec<RosterDeviceResult>,
    /// In-scope MDM computers whose join or platform could not be decided.
    pub undecided_mdm_devices: Vec<RosterDeviceResult>,
}

/// Compact `O(1)` judged summary attached to [`CheckResult`] so portable exports always fit within
/// `portable::MAX_BYTES` (64 KiB) for any fleet size while replaying deterministically offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    pub judged: bool,
    pub total_in_scope_hosts: u32,
    pub workstation_hosts: u32,
    pub internet_facing_servers: u32,
    pub non_internet_facing_servers: u32,
    pub unclassified_servers: u32,
    pub unknown_product_type_hosts: u32,
    pub rfm_yes_hosts: u32,
    pub rfm_no_hosts: u32,
    pub rfm_unknown_hosts: u32,
    pub hosts_with_last_seen: u32,
    pub hosts_missing_last_seen: u32,
    pub hosts_future_last_seen: u32,
    pub oldest_last_seen: Option<DateTime<Utc>>,
    pub mdm_matched_computers: u32,
    pub mdm_unmatched_computers: u32,
    pub mdm_undecided_computers: u32,
}

impl JudgedInputs {
    fn server_hosts(&self) -> Option<u32> {
        self.internet_facing_servers
            .checked_add(self.non_internet_facing_servers)?
            .checked_add(self.unclassified_servers)
    }

    /// Checks structural consistency, forward clock-skew bounds, and overflow safety using checked
    /// arithmetic.
    pub fn consistent(&self, observed_at: DateTime<Utc>) -> bool {
        if !self.judged {
            return self.total_in_scope_hosts == 0
                && self.workstation_hosts == 0
                && self.internet_facing_servers == 0
                && self.non_internet_facing_servers == 0
                && self.unclassified_servers == 0
                && self.unknown_product_type_hosts == 0
                && self.rfm_yes_hosts == 0
                && self.rfm_no_hosts == 0
                && self.rfm_unknown_hosts == 0
                && self.hosts_with_last_seen == 0
                && self.hosts_missing_last_seen == 0
                && self.hosts_future_last_seen == 0
                && self.oldest_last_seen.is_none()
                && self.mdm_matched_computers == 0
                && self.mdm_unmatched_computers == 0
                && self.mdm_undecided_computers == 0;
        }
        let Some(server_hosts) = self.server_hosts() else {
            return false;
        };
        if self.unclassified_servers > 0
            && (self.internet_facing_servers > 0 || self.non_internet_facing_servers > 0)
        {
            return false;
        }
        let Some(segment_sum) = self
            .workstation_hosts
            .checked_add(server_hosts)
            .and_then(|n| n.checked_add(self.unknown_product_type_hosts))
        else {
            return false;
        };
        if segment_sum != self.total_in_scope_hosts {
            return false;
        }
        let Some(rfm_sum) = self
            .rfm_yes_hosts
            .checked_add(self.rfm_no_hosts)
            .and_then(|n| n.checked_add(self.rfm_unknown_hosts))
        else {
            return false;
        };
        if rfm_sum != self.total_in_scope_hosts {
            return false;
        }
        let Some(last_seen_sum) = self
            .hosts_with_last_seen
            .checked_add(self.hosts_missing_last_seen)
            .and_then(|n| n.checked_add(self.hosts_future_last_seen))
        else {
            return false;
        };
        if last_seen_sum != self.total_in_scope_hosts {
            return false;
        }
        if (self.hosts_with_last_seen > 0) != self.oldest_last_seen.is_some() {
            return false;
        }
        if self
            .oldest_last_seen
            .is_some_and(|ts| ts > observed_at + MAX_CLOCK_SKEW)
        {
            return false;
        }
        if self.mdm_matched_computers > self.total_in_scope_hosts {
            return false;
        }
        if self
            .total_in_scope_hosts
            .checked_add(self.mdm_unmatched_computers)
            .and_then(|n| n.checked_add(self.mdm_undecided_computers))
            .is_none()
        {
            return false;
        }
        self.mdm_matched_computers
            .checked_add(self.mdm_unmatched_computers)
            .and_then(|n| n.checked_add(self.mdm_undecided_computers))
            .is_some()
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
        let Some(hours) = parameters.max_last_seen_staleness_hours else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        if hours == 0 {
            return None;
        }
        let window = Duration::try_hours(i64::from(hours))?;
        if parameters.falcon_insight_xdr_confirmed != Some(true) {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let server_hosts = self.server_hosts()?;
        if server_hosts > 0 && !parameters.exposure_confirmed() {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let total_assets = self
            .total_in_scope_hosts
            .checked_add(self.mdm_unmatched_computers)?
            .checked_add(self.mdm_undecided_computers)?;
        let any_stale = self
            .oldest_last_seen
            .is_some_and(|last_seen| observed_at.signed_duration_since(last_seen) > window);
        let any_fail = self.mdm_unmatched_computers > 0 || self.rfm_yes_hosts > 0 || any_stale;
        let any_undecided = self.mdm_undecided_computers > 0
            || self.rfm_unknown_hosts > 0
            || self.hosts_missing_last_seen > 0
            || self.hosts_future_last_seen > 0
            || self.unknown_product_type_hosts > 0;
        Some(if any_fail {
            ContractOutcome::Failed
        } else if any_undecided || total_assets == 0 {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

/// Stored receipt for [`RULE`] inside the multi-rule CrowdStrike Falcon run receipt.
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

    /// Recomputes the assessment offline from stored `inputs` under `settings`.
    pub fn replay(&self, inputs: &Inputs, settings: &Settings) -> Assessment {
        assess(inputs, settings)
    }

    /// Replays using the parameters recorded on this receipt, returning `None` if `rule_version`
    /// is not recognized by this release.
    pub fn replay_recorded(&self, inputs: &Inputs) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(inputs, &self.parameters).outcome)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProductType {
    Workstation,
    Server,
    OutOfScope,
    Unknown,
}

fn classify_product_type(value: Option<&str>) -> ProductType {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return ProductType::Unknown;
    };
    match raw.to_ascii_lowercase().as_str() {
        "workstation" => ProductType::Workstation,
        "server" | "domain controller" => ProductType::Server,
        "mobile" | "pod" => ProductType::OutOfScope,
        _ => ProductType::Unknown,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RfmState {
    No,
    Yes,
    Unknown,
}

fn classify_rfm(value: Option<&str>) -> RfmState {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return RfmState::Unknown;
    };
    match raw.to_ascii_lowercase().as_str() {
        "no" => RfmState::No,
        "yes" => RfmState::Yes,
        _ => RfmState::Unknown,
    }
}

fn host_matches_internet_facing(
    host: &Host,
    internet_facing_groups: &BTreeSet<String>,
    internet_facing_tags: &BTreeSet<String>,
) -> bool {
    let group_match = !internet_facing_groups.is_empty()
        && host.groups.iter().any(|group| {
            let normalized = group.trim().to_ascii_lowercase();
            !normalized.is_empty() && internet_facing_groups.contains(&normalized)
        });
    let tag_match = !internet_facing_tags.is_empty()
        && host.tags.iter().any(|tag| {
            let normalized = tag.trim().to_ascii_lowercase();
            !normalized.is_empty() && internet_facing_tags.contains(&normalized)
        });
    group_match || tag_match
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

struct RosterJoin<'a> {
    matched_by_host: BTreeMap<&'a str, (&'a device_roster::Device, MatchedBy)>,
    matched_computers: u32,
    unmatched_devices: Vec<RosterDeviceResult>,
    undecided_devices: Vec<RosterDeviceResult>,
}

fn join_mdm_roster<'a>(
    recorded: &'a device_roster::Recorded,
    hosts: &[&'a Host],
) -> RosterJoin<'a> {
    let mut host_serials: BTreeMap<&str, Option<String>> = BTreeMap::new();
    let mut hosts_by_serial: BTreeMap<String, Vec<&'a Host>> = BTreeMap::new();
    let mut hosts_by_hostname: BTreeMap<String, Vec<&'a Host>> = BTreeMap::new();
    for &host in hosts {
        let serial = host
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial);
        if let Some(serial_key) = &serial {
            hosts_by_serial
                .entry(serial_key.clone())
                .or_default()
                .push(host);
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
                .push(host);
        }
    }

    let roster_devices = latest_by_id(&recorded.roster.devices, |device| &device.id);
    let mut roster_serials: BTreeSet<String> = BTreeSet::new();
    for &device in &roster_devices {
        if let Some(serial) = device
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial)
        {
            roster_serials.insert(serial);
        }
    }

    // Reserve every Falcon host whose normalized serial matches ANY roster device (including
    // Platform::Other and non-computer devices) so hostname fallback never steals another
    // roster device's host.
    let mut serial_claimed_hosts: BTreeSet<&str> = BTreeSet::new();
    for serial in &roster_serials {
        if let Some(matched) = hosts_by_serial.get(serial) {
            for host in matched {
                serial_claimed_hosts.insert(host.device_id.as_str());
            }
        }
    }

    let mut candidates: Vec<NormalizedComputer<'a>> = Vec::new();
    let mut undecided_devices: Vec<RosterDeviceResult> = Vec::new();

    for device in roster_devices {
        if device.platform.is_non_computer() {
            continue;
        }
        if !device.platform.is_computer() {
            undecided_devices.push(RosterDeviceResult {
                device_id: device.id.clone(),
                serial_number: device.serial_number.clone(),
                hostname: device.hostname.clone(),
                platform: device.platform,
                matched_falcon_device_id: None,
                matched_by: None,
                standing: RosterDeviceStanding::PlatformUnknown,
                reason: "Device platform is unmapped or missing, so scope is undecided.".to_owned(),
            });
            continue;
        }
        let norm_serial = device
            .serial_number
            .as_deref()
            .and_then(device_roster::normalize_serial);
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

    // Pass 1: primary exact normalized serial-number matching.
    let mut tentative: Vec<Option<MatchCandidate<'a>>> = vec![None; candidates.len()];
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
            let matching_hosts: Vec<&'a Host> = hosts_by_hostname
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

    // Pass 3: cross-computer collision detection (two MDM computers resolving to one Falcon host).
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

    let mut matched_by_host: BTreeMap<&'a str, (&'a device_roster::Device, MatchedBy)> =
        BTreeMap::new();
    let mut matched_computers = 0u32;
    let mut unmatched_devices: Vec<RosterDeviceResult> = Vec::new();

    for (computer, resolved) in candidates.iter().zip(tentative) {
        match resolved.unwrap_or(MatchCandidate::Unmatched) {
            MatchCandidate::Matched(host, matched_by) => {
                matched_computers = matched_computers.saturating_add(1);
                matched_by_host.insert(host.device_id.as_str(), (computer.device, matched_by));
            }
            MatchCandidate::Unmatched => {
                unmatched_devices.push(RosterDeviceResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: None,
                    matched_by: None,
                    standing: RosterDeviceStanding::Unmatched,
                    reason: "No matching CrowdStrike Falcon host was found for this MDM device."
                        .to_owned(),
                });
            }
            MatchCandidate::Ambiguous(message) => {
                undecided_devices.push(RosterDeviceResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: None,
                    matched_by: None,
                    standing: RosterDeviceStanding::Ambiguous,
                    reason: message.to_owned(),
                });
            }
            MatchCandidate::NoMatchKey => {
                undecided_devices.push(RosterDeviceResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_falcon_device_id: None,
                    matched_by: None,
                    standing: RosterDeviceStanding::NoMatchKey,
                    reason: "Managed computer has neither a serial number nor a hostname to match against Falcon."
                        .to_owned(),
                });
            }
        }
    }

    unmatched_devices
        .sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));
    undecided_devices
        .sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));

    RosterJoin {
        matched_by_host,
        matched_computers,
        unmatched_devices,
        undecided_devices,
    }
}

fn empty_insufficient_assessment(
    coverage: Coverage,
    missing_parameters: Vec<String>,
    xdr_entitlement_confirmed: Option<bool>,
    roster_source: Option<String>,
    roster_complete: bool,
    observed_at: DateTime<Utc>,
) -> Assessment {
    Assessment {
        outcome: Outcome::InsufficientEvidence,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        xdr_entitlement_confirmed,
        roster_source,
        roster_complete,
        observed_at,
        in_scope_hosts: 0,
        workstations: 0,
        internet_facing_servers: 0,
        non_internet_facing_servers: 0,
        unclassified_servers: 0,
        unknown_product_type_hosts: 0,
        healthy_hosts: 0,
        rfm_failing_hosts: 0,
        stale_hosts: 0,
        hosts_future_last_seen: 0,
        undecided_hosts: 0,
        mdm_in_scope_computers: 0,
        mdm_matched_computers: 0,
        mdm_unmatched_computers: 0,
        mdm_undecided_computers: 0,
        hosts: Vec::new(),
        unmatched_mdm_devices: Vec::new(),
        undecided_mdm_devices: Vec::new(),
    }
}

fn base_missing_parameters(parameters: &Parameters) -> Vec<String> {
    let mut missing = Vec::new();
    if parameters.max_last_seen_staleness_hours.is_none() {
        missing.push(MAX_LAST_SEEN_STALENESS_HOURS.key.to_owned());
    }
    if parameters.falcon_insight_xdr_confirmed.is_none() {
        missing.push(FALCON_INSIGHT_XDR_CONFIRMED.key.to_owned());
    }
    missing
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
        return (
            empty_insufficient_assessment(
                coverage,
                base_missing_parameters(parameters),
                parameters.falcon_insight_xdr_confirmed,
                roster_source,
                roster_complete,
                inputs.observed_at,
            ),
            JudgedInputs::default(),
        );
    }

    if inputs
        .roster
        .as_ref()
        .is_some_and(|recorded| !recorded.roster.complete)
    {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return (
            empty_insufficient_assessment(
                coverage,
                base_missing_parameters(parameters),
                parameters.falcon_insight_xdr_confirmed,
                roster_source,
                false,
                inputs.observed_at,
            ),
            JudgedInputs::default(),
        );
    }

    let hosts = latest_by_id(&inputs.hosts, |host| &host.device_id);
    let roster_join = inputs
        .roster
        .as_ref()
        .map(|recorded| join_mdm_roster(recorded, &hosts));

    let exposure_confirmed = parameters.exposure_confirmed();
    let internet_facing_groups =
        normalized_selector_set(parameters.internet_facing_host_groups.as_deref());
    let internet_facing_tags =
        normalized_selector_set(parameters.internet_facing_host_tags.as_deref());
    let window = parameters
        .max_last_seen_staleness_hours
        .filter(|&hours| hours > 0)
        .and_then(|hours| Duration::try_hours(i64::from(hours)));
    let xdr_confirmed = parameters.falcon_insight_xdr_confirmed == Some(true);

    let mut judged = JudgedInputs {
        judged: true,
        ..JudgedInputs::default()
    };
    if let Some(join) = &roster_join {
        judged.mdm_matched_computers = join.matched_computers;
        judged.mdm_unmatched_computers =
            join.unmatched_devices.len().try_into().unwrap_or(u32::MAX);
        judged.mdm_undecided_computers =
            join.undecided_devices.len().try_into().unwrap_or(u32::MAX);
    }

    let mut host_results: Vec<HostResult> = Vec::with_capacity(hosts.len());
    let mut healthy_hosts = 0u32;
    let mut stale_hosts = 0u32;
    let mut undecided_hosts = 0u32;
    let skew_limit = inputs.observed_at + MAX_CLOCK_SKEW;

    for host in hosts {
        let matched_mdm = roster_join
            .as_ref()
            .and_then(|join| join.matched_by_host.get(host.device_id.as_str()).copied());
        let product_type = classify_product_type(host.product_type_desc.as_deref());
        let segment = match product_type {
            ProductType::Workstation => HostSegment::Workstation,
            ProductType::Server => {
                if !exposure_confirmed {
                    HostSegment::UnclassifiedServer
                } else if host_matches_internet_facing(
                    host,
                    &internet_facing_groups,
                    &internet_facing_tags,
                ) {
                    HostSegment::InternetFacingServer
                } else {
                    HostSegment::NonInternetFacingServer
                }
            }
            ProductType::OutOfScope => {
                if matched_mdm.is_some() {
                    HostSegment::Unknown
                } else {
                    HostSegment::OutOfScope
                }
            }
            ProductType::Unknown => HostSegment::Unknown,
        };

        if segment == HostSegment::OutOfScope {
            host_results.push(HostResult {
                device_id: host.device_id.clone(),
                hostname: host.hostname.clone(),
                serial_number: host.serial_number.clone(),
                platform_name: host.platform_name.clone(),
                product_type_desc: host.product_type_desc.clone(),
                agent_version: host.agent_version.clone(),
                reduced_functionality_mode: host.reduced_functionality_mode.clone(),
                last_seen: host.last_seen,
                status: host.status.clone(),
                groups: host.groups.clone(),
                tags: host.tags.clone(),
                segment,
                matched_mdm_device_id: None,
                matched_by: None,
                standing: HostStanding::OutOfScope,
                reason: "Non-workstation, non-server Falcon sensor type is out of scope."
                    .to_owned(),
            });
            continue;
        }

        judged.total_in_scope_hosts = judged.total_in_scope_hosts.saturating_add(1);
        match segment {
            HostSegment::Workstation => {
                judged.workstation_hosts = judged.workstation_hosts.saturating_add(1);
            }
            HostSegment::InternetFacingServer => {
                judged.internet_facing_servers = judged.internet_facing_servers.saturating_add(1);
            }
            HostSegment::NonInternetFacingServer => {
                judged.non_internet_facing_servers =
                    judged.non_internet_facing_servers.saturating_add(1);
            }
            HostSegment::UnclassifiedServer => {
                judged.unclassified_servers = judged.unclassified_servers.saturating_add(1);
            }
            HostSegment::Unknown => {
                judged.unknown_product_type_hosts =
                    judged.unknown_product_type_hosts.saturating_add(1);
            }
            HostSegment::OutOfScope => {}
        }

        let rfm = classify_rfm(host.reduced_functionality_mode.as_deref());
        match rfm {
            RfmState::Yes => judged.rfm_yes_hosts = judged.rfm_yes_hosts.saturating_add(1),
            RfmState::No => judged.rfm_no_hosts = judged.rfm_no_hosts.saturating_add(1),
            RfmState::Unknown => {
                judged.rfm_unknown_hosts = judged.rfm_unknown_hosts.saturating_add(1);
            }
        }

        let future_last_seen = host.last_seen.is_some_and(|ts| ts > skew_limit);
        match host.last_seen {
            Some(last_seen) if !future_last_seen => {
                judged.hosts_with_last_seen = judged.hosts_with_last_seen.saturating_add(1);
                judged.oldest_last_seen = Some(
                    judged
                        .oldest_last_seen
                        .map_or(last_seen, |oldest| oldest.min(last_seen)),
                );
            }
            Some(_) => {
                judged.hosts_future_last_seen = judged.hosts_future_last_seen.saturating_add(1);
            }
            None => {
                judged.hosts_missing_last_seen = judged.hosts_missing_last_seen.saturating_add(1);
            }
        }

        let stale = window.is_some_and(|limit| {
            host.last_seen.is_some_and(|ts| {
                !future_last_seen && inputs.observed_at.signed_duration_since(ts) > limit
            })
        });
        if stale {
            stale_hosts = stale_hosts.saturating_add(1);
        }

        let (standing, reason) = match (rfm, stale) {
            (RfmState::Yes, true) => (
                HostStanding::ReducedFunctionalityAndStale,
                "Falcon sensor is in reduced functionality mode (reduced_functionality_mode = \"yes\") and its last_seen timestamp exceeds the staleness limit.".to_owned(),
            ),
            (RfmState::Yes, false) => (
                HostStanding::ReducedFunctionality,
                "Falcon sensor is in reduced functionality mode (reduced_functionality_mode = \"yes\"), impairing EDR telemetry.".to_owned(),
            ),
            (_, true) => (
                HostStanding::Stale,
                "Falcon host last_seen timestamp exceeds the operator staleness limit.".to_owned(),
            ),
            (RfmState::Unknown, false) => (
                HostStanding::RfmUnknown,
                "Falcon host reduced_functionality_mode is missing or unrecognized, so sensor telemetry health cannot be confirmed.".to_owned(),
            ),
            (RfmState::No, false) if host.last_seen.is_none() => (
                HostStanding::LastSeenUnknown,
                "Falcon host last_seen timestamp is missing or unreadable.".to_owned(),
            ),
            (RfmState::No, false) if future_last_seen => (
                HostStanding::LastSeenUnknown,
                "Falcon host last_seen timestamp exceeds the forward clock-skew tolerance and cannot be trusted.".to_owned(),
            ),
            (RfmState::No, false) if segment == HostSegment::Unknown => (
                HostStanding::ProductTypeUnknown,
                "Falcon host product_type_desc is missing or unrecognized, so ISM-0109 vs ISM-1906/ISM-1907 segmentation is undecided.".to_owned(),
            ),
            (RfmState::No, false) if segment == HostSegment::UnclassifiedServer => (
                HostStanding::NotDecided,
                "Server host requires internet_facing_host_groups or internet_facing_host_tags to separate ISM-1906 from ISM-1907.".to_owned(),
            ),
            (RfmState::No, false) if window.is_none() => (
                HostStanding::NotDecided,
                "Waiting for max_last_seen_staleness_hours to be configured on this test's Settings page.".to_owned(),
            ),
            (RfmState::No, false) if !xdr_confirmed => (
                HostStanding::NotDecided,
                "Waiting for Falcon Insight XDR entitlement confirmation (falcon_insight_xdr_confirmed = true).".to_owned(),
            ),
            (RfmState::No, false) => (
                HostStanding::Healthy,
                "Falcon sensor is healthy (reduced_functionality_mode = \"no\") and reporting within the staleness limit.".to_owned(),
            ),
        };

        if standing == HostStanding::Healthy {
            healthy_hosts = healthy_hosts.saturating_add(1);
        } else if standing.is_undecided() {
            undecided_hosts = undecided_hosts.saturating_add(1);
        }

        host_results.push(HostResult {
            device_id: host.device_id.clone(),
            hostname: host.hostname.clone(),
            serial_number: host.serial_number.clone(),
            platform_name: host.platform_name.clone(),
            product_type_desc: host.product_type_desc.clone(),
            agent_version: host.agent_version.clone(),
            reduced_functionality_mode: host.reduced_functionality_mode.clone(),
            last_seen: host.last_seen,
            status: host.status.clone(),
            groups: host.groups.clone(),
            tags: host.tags.clone(),
            segment,
            matched_mdm_device_id: matched_mdm.map(|(device, _)| device.id.clone()),
            matched_by: matched_mdm.map(|(_, by)| by),
            standing,
            reason,
        });
    }

    let server_hosts = judged.server_hosts().unwrap_or(u32::MAX);
    let mut missing_parameters = base_missing_parameters(parameters);
    if server_hosts > 0 && !exposure_confirmed {
        missing_parameters.push(INTERNET_FACING_HOST_GROUPS.key.to_owned());
        missing_parameters.push(INTERNET_FACING_HOST_TAGS.key.to_owned());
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

    let (unmatched_mdm_devices, undecided_mdm_devices) = match roster_join {
        Some(join) => (join.unmatched_devices, join.undecided_devices),
        None => (Vec::new(), Vec::new()),
    };
    let mdm_in_scope_computers = judged
        .mdm_matched_computers
        .saturating_add(judged.mdm_unmatched_computers)
        .saturating_add(judged.mdm_undecided_computers);

    (
        Assessment {
            outcome,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters,
            xdr_entitlement_confirmed: parameters.falcon_insight_xdr_confirmed,
            roster_source,
            roster_complete,
            observed_at: inputs.observed_at,
            in_scope_hosts: judged.total_in_scope_hosts,
            workstations: judged.workstation_hosts,
            internet_facing_servers: judged.internet_facing_servers,
            non_internet_facing_servers: judged.non_internet_facing_servers,
            unclassified_servers: judged.unclassified_servers,
            unknown_product_type_hosts: judged.unknown_product_type_hosts,
            healthy_hosts,
            rfm_failing_hosts: judged.rfm_yes_hosts,
            stale_hosts,
            hosts_future_last_seen: judged.hosts_future_last_seen,
            undecided_hosts,
            mdm_in_scope_computers,
            mdm_matched_computers: judged.mdm_matched_computers,
            mdm_unmatched_computers: judged.mdm_unmatched_computers,
            mdm_undecided_computers: judged.mdm_undecided_computers,
            hosts: host_results,
            unmatched_mdm_devices,
            undecided_mdm_devices,
        },
        judged,
    )
}

/// Evaluates `inputs` under `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    assess_parameters(inputs, &Parameters::from_settings(settings))
}

/// Evaluates `inputs` under pre-resolved `parameters`.
pub fn assess_parameters(inputs: &Inputs, parameters: &Parameters) -> Assessment {
    evaluate(inputs, parameters).0
}

fn judge_edr(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    let parameters = Parameters::from_settings(&judged.settings);
    let exposure_confirmed = parameters.exposure_confirmed();
    if !exposure_confirmed
        && (inputs.internet_facing_servers > 0 || inputs.non_internet_facing_servers > 0)
    {
        return None;
    }
    if exposure_confirmed && inputs.unclassified_servers > 0 {
        return None;
    }
    if inputs.internet_facing_servers > 0 && !parameters.has_exposure_selectors() {
        return None;
    }
    inputs.outcome(&parameters, judged.finished_at)
}

fn parameter_by_key(key: &str) -> Option<&'static Parameter> {
    PARAMETERS.parameters.iter().find(|param| param.key == key)
}

fn format_list(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

fn host_observation(host: &HostResult, observed_at: DateTime<Utc>) -> Observation {
    let label_id = host
        .hostname
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            host.serial_number
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or(&host.device_id);
    let mdm_join = match (&host.matched_mdm_device_id, host.matched_by) {
        (Some(mdm_id), Some(MatchedBy::Serial)) => format!("MDM device {mdm_id} (serial)"),
        (Some(mdm_id), Some(MatchedBy::Hostname)) => format!("MDM device {mdm_id} (hostname)"),
        _ => "none".to_owned(),
    };
    Observation {
        key: format!("host-{}", host.device_id),
        label: format!("Host {label_id}"),
        detail: format!(
            "Device ID {}; hostname {}; serial {}; platform {}; product_type_desc {}; segment {}; agent {}; reduced_functionality_mode {}; last_seen {}; status {}; groups [{}]; tags [{}]; MDM join {mdm_join}. {}",
            host.device_id,
            host.hostname.as_deref().unwrap_or("none"),
            host.serial_number.as_deref().unwrap_or("none"),
            host.platform_name.as_deref().unwrap_or("unknown"),
            host.product_type_desc.as_deref().unwrap_or("unknown"),
            host.segment.label(),
            host.agent_version.as_deref().unwrap_or("unknown"),
            host.reduced_functionality_mode
                .as_deref()
                .unwrap_or("unknown"),
            format_when(host.last_seen, "never"),
            host.status.as_deref().unwrap_or("unknown"),
            format_list(&host.groups),
            format_list(&host.tags),
            host.reason,
        ),
        source: format!("{SOURCE}, Falcon host {}", host.device_id),
        observed_at,
    }
}

fn roster_device_observation(
    device: &RosterDeviceResult,
    prefix: &str,
    observed_at: DateTime<Utc>,
) -> Observation {
    let label_id = device
        .serial_number
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| device.hostname.as_deref().filter(|s| !s.trim().is_empty()))
        .unwrap_or(&device.device_id);
    Observation {
        key: format!("{prefix}-{}", device.device_id),
        label: format!("MDM device {label_id}"),
        detail: format!(
            "Platform {:?}; serial {}; hostname {}. {}",
            device.platform,
            device.serial_number.as_deref().unwrap_or("none"),
            device.hostname.as_deref().unwrap_or("none"),
            device.reason,
        ),
        source: format!("{SOURCE}, MDM device {}", device.device_id),
        observed_at,
    }
}

enum ListedItem<'a> {
    UnmatchedMdm(&'a RosterDeviceResult),
    UndecidedMdm(&'a RosterDeviceResult),
    Host(&'a HostResult),
}

impl ListedItem<'_> {
    fn observation(&self, observed_at: DateTime<Utc>) -> Observation {
        match self {
            Self::UnmatchedMdm(device) => {
                roster_device_observation(device, "mdm-unmatched", observed_at)
            }
            Self::UndecidedMdm(device) => {
                roster_device_observation(device, "mdm-undecided", observed_at)
            }
            Self::Host(host) => host_observation(host, observed_at),
        }
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs and binary-searching listed per-host / MDM observations to
/// guarantee the export stays within `portable::MAX_BYTES` (64 KiB).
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

    let summary_detail = if let Some(error) = inputs.hosts_error {
        source_error_detail(
            error,
            "GET /devices/combined/devices/v1",
            HOSTS_SCOPE,
            "hosts",
        )
    } else if let Some(recorded) = inputs.roster.as_ref().filter(|r| !r.roster.complete) {
        let all = recorded.source_label();
        match recorded.incomplete_source_label() {
            Some(incomplete) if incomplete != all => format!(
                "The latest device roster from {incomplete} is incomplete (active device connectors: {all}), so MDM workstation EDR telemetry coverage cannot be judged."
            ),
            Some(incomplete) => format!(
                "The latest device roster from {incomplete} is incomplete, so MDM workstation EDR telemetry coverage cannot be judged."
            ),
            None => format!(
                "The latest device roster from {all} is incomplete, so MDM workstation EDR telemetry coverage cannot be judged."
            ),
        }
    } else {
        let roster_note = match &assessment.roster_source {
            Some(source) => format!(
                "MDM roster ({source}): {} matched, {} unmatched, {} undecided. Servers are evaluated from enrolled Falcon hosts only (not reconciled against an external cloud or server inventory).",
                assessment.mdm_matched_computers,
                assessment.mdm_unmatched_computers,
                assessment.mdm_undecided_computers,
            ),
            None => {
                "No MDM device roster was connected; only observed Falcon hosts were evaluated, so unmanaged workstations absent from Falcon cannot be detected. Servers are evaluated from enrolled Falcon hosts only (not reconciled against an external cloud or server inventory)."
                    .to_owned()
            }
        };
        format!(
            "{} of {} in-scope Falcon hosts are healthy ({} workstations [ISM-0109], {} internet-facing servers [ISM-1906], {} non-internet-facing servers [ISM-1907], {} unclassified servers, {} unknown product_type_desc); {} in reduced functionality mode, {} stale, {} undecided. {roster_note} Partial automated evidence: confirms healthy EDR telemetry streaming with Falcon Insight XDR; human/SOC alert analysis timeliness is evidenced separately.",
            assessment.healthy_hosts,
            assessment.in_scope_hosts,
            assessment.workstations,
            assessment.internet_facing_servers,
            assessment.non_internet_facing_servers,
            assessment.unclassified_servers,
            assessment.unknown_product_type_hosts,
            assessment.rfm_failing_hosts,
            assessment.stale_hosts,
            assessment.undecided_hosts,
        )
    };

    let mut facts = vec![Observation {
        key: "edr-telemetry".to_owned(),
        label: "EDR telemetry coverage".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if inputs.hosts_error == Some(SourceError::ScopeDenied) {
        facts.push(Observation {
            key: format!("scope-{HOSTS_SCOPE}"),
            label: "Scope not granted".to_owned(),
            detail: format!(
                "CrowdStrike Falcon refused GET /devices/combined/devices/v1, which requires {HOSTS_SCOPE}."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    if parameters.falcon_insight_xdr_confirmed == Some(false) {
        facts.push(Observation {
            key: "xdr-entitlement-unconfirmed".to_owned(),
            label: "Falcon Insight XDR entitlement unconfirmed".to_owned(),
            detail: "falcon_insight_xdr_confirmed is set to false. Confirm an active Falcon Insight XDR entitlement before this check can pass."
                .to_owned(),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    for key in &assessment.missing_parameters {
        let detail = parameter_by_key(key)
            .map(test_settings::missing_setting_detail)
            .unwrap_or_else(|| {
                format!(
                    "The operator parameter {key} is not set on this test's Settings page, so the check cannot decide."
                )
            });
        facts.push(Observation {
            key: format!("parameter-{key}"),
            label: "Parameter not set".to_owned(),
            detail,
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    let mut listed: Vec<(u8, ListedItem<'_>)> = Vec::new();
    for device in &assessment.unmatched_mdm_devices {
        listed.push((0, ListedItem::UnmatchedMdm(device)));
    }
    for host in &assessment.hosts {
        if host.standing == HostStanding::OutOfScope {
            continue;
        }
        let priority = if host.standing.is_failing() {
            0
        } else if host.standing.is_undecided() {
            1
        } else {
            2
        };
        listed.push((priority, ListedItem::Host(host)));
    }
    for device in &assessment.undecided_mdm_devices {
        listed.push((1, ListedItem::UndecidedMdm(device)));
    }
    listed.sort_by_key(|(priority, _)| *priority);
    let listed: Vec<ListedItem<'_>> = listed.into_iter().map(|(_, item)| item).collect();

    let description = if inputs.hosts_error.is_some()
        || inputs.roster.as_ref().is_some_and(|r| !r.roster.complete)
    {
        "CrowdStrike Falcon EDR telemetry coverage could not be judged because the Falcon host listing or active MDM device roster was incomplete."
            .to_owned()
    } else {
        format!(
            "CrowdStrike Falcon EDR telemetry coverage across {} in-scope Falcon hosts and {} MDM computers.",
            assessment.in_scope_hosts, assessment.mdm_in_scope_computers
        )
    };

    let blocking_settings: Vec<&str> = assessment
        .missing_parameters
        .iter()
        .map(String::as_str)
        .collect();

    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|item| item.observation(finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "edr-items-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more hosts or MDM devices are counted above and not listed here; the run's receipt holds each of them.",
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
                    requested_scope: vec!["hosts".to_owned(), "device_roster".to_owned()],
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
            Config, observe_all,
            rules::RuleSettings,
            test_support::{
                ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page,
                alerts_query_path, complete_roster, hosts_page, incomplete_roster, roster_device,
                secret_file,
            },
        },
        device_roster::{Recorded, Roster},
        test_settings::{Setting, State as SettingState, Value as SettingValue},
    };

    const WORKSPACE: &str = "northwind";
    const FAST_BACKOFF: StdDuration = StdDuration::from_millis(1);

    fn edr_settings(
        max_hours: Option<u32>,
        xdr_confirmed: Option<bool>,
        if_groups: Option<Vec<&str>>,
        if_tags: Option<Vec<&str>>,
    ) -> Settings {
        let mut settings = Settings::defaults(PARAMETERS.parameters);
        if let Some(hours) = max_hours {
            settings = settings.with_for(
                PARAMETERS.parameters,
                MAX_LAST_SEEN_STALENESS_HOURS.key,
                SettingValue::Label {
                    label: hours.to_string(),
                },
            );
        }
        if let Some(confirmed) = xdr_confirmed {
            settings = settings.with_for(
                PARAMETERS.parameters,
                FALCON_INSIGHT_XDR_CONFIRMED.key,
                SettingValue::Label {
                    label: if confirmed { "true" } else { "false" }.to_owned(),
                },
            );
        }
        if let Some(groups) = if_groups {
            settings = settings.with_for(
                PARAMETERS.parameters,
                INTERNET_FACING_HOST_GROUPS.key,
                SettingValue::Names {
                    names: groups.into_iter().map(str::to_owned).collect(),
                },
            );
        }
        if let Some(tags) = if_tags {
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

    fn rule_settings_with(edr: Settings) -> RuleSettings {
        RuleSettings {
            edr_telemetry_coverage: edr,
            ..RuleSettings::defaults()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn host_json(
        device_id: &str,
        serial: Option<&str>,
        hostname: Option<&str>,
        platform_name: Option<&str>,
        product_type_desc: Option<&str>,
        rfm: Option<&str>,
        last_seen: Option<DateTime<Utc>>,
        groups: &[&str],
        tags: &[&str],
    ) -> Value {
        json!({
            "device_id": device_id,
            "serial_number": serial,
            "hostname": hostname,
            "platform_name": platform_name,
            "os_version": "15.1",
            "product_type_desc": product_type_desc,
            "agent_version": "7.20.19001.0",
            "reduced_functionality_mode": rfm,
            "last_seen": last_seen.map(|dt| dt.to_rfc3339()),
            "status": "normal",
            "groups": groups,
            "tags": tags
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_host(
        device_id: &str,
        serial: Option<&str>,
        hostname: Option<&str>,
        product_type_desc: Option<&str>,
        rfm: Option<&str>,
        last_seen: Option<DateTime<Utc>>,
        groups: &[&str],
        tags: &[&str],
    ) -> Host {
        Host {
            device_id: device_id.to_owned(),
            serial_number: serial.map(str::to_owned),
            hostname: hostname.map(str::to_owned),
            platform_name: Some("Linux".to_owned()),
            os_version: Some("Ubuntu 24.04".to_owned()),
            agent_version: Some("7.20.19001.0".to_owned()),
            last_seen,
            status: Some("normal".to_owned()),
            reduced_functionality_mode: rfm.map(str::to_owned),
            product_type_desc: product_type_desc.map(str::to_owned),
            internet_exposure: None,
            groups: groups.iter().map(|s| (*s).to_owned()).collect(),
            tags: tags.iter().map(|s| (*s).to_owned()).collect(),
            sensor_update_policy: None,
        }
    }

    async fn run_fixture(
        fake: &FakeFalcon,
        roster: Option<Recorded>,
        edr: Settings,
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
            roster,
            &rule_settings_with(edr),
            crate::crowdstrike_falcon::deadline(),
        )
        .await;
        (config, collected)
    }

    fn verify_portable(
        config: &Config,
        collected: &crate::crowdstrike_falcon::Collected,
    ) -> (CheckResult, portable::Bundle, portable::Verification) {
        let edr_receipt = collected.receipt.edr_telemetry_coverage.as_ref().unwrap();
        let check = result(
            WORKSPACE,
            config.base_url(),
            &config.target_name(),
            &collected.receipt.inputs,
            &edr_receipt.assessment,
            &collected.rule_settings.edr_telemetry_coverage,
            collected.started_at,
        );
        assert!(portable::fits(WORKSPACE, &check));
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, check.outcome());
        assert_eq!(
            edr_receipt.replay_recorded(&collected.receipt.inputs),
            Some(edr_receipt.assessment.outcome)
        );
        assert_eq!(
            edr_receipt
                .replay(
                    &collected.receipt.inputs,
                    &collected.rule_settings.edr_telemetry_coverage
                )
                .outcome,
            edr_receipt.assessment.outcome
        );
        (check, bundle, verified)
    }

    fn verify_portable_unit(
        inputs: &Inputs,
        settings: &Settings,
    ) -> (Assessment, CheckResult, portable::Verification) {
        let receipt = RuleReceipt::new(inputs, settings);
        let assessment = receipt.assessment.clone();
        assert_eq!(receipt.replay_recorded(inputs), Some(assessment.outcome));
        assert_eq!(receipt.replay(inputs, settings), assessment);

        let check = result(
            WORKSPACE,
            "https://api.crowdstrike.com",
            "CrowdStrike Falcon (us-1)",
            inputs,
            &assessment,
            settings,
            inputs.observed_at,
        );
        assert!(portable::fits(WORKSPACE, &check));
        let bundle = portable::export(WORKSPACE, &check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, check.outcome());
        assert_eq!(verified.outcome, assessment.outcome.contract());
        (assessment, check, verified)
    }

    #[tokio::test]
    async fn all_mdm_workstations_and_tagged_servers_healthy_pass_and_replay_offline() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host_json(
                        "aid-ws-1",
                        Some("SN-WS-1"),
                        Some("ws-1.northwind.example"),
                        Some("Mac"),
                        Some("Workstation"),
                        Some("no"),
                        Some(now - ChronoDuration::hours(2)),
                        &["grp-workstations"],
                        &["FalconGroupingTags/corp-laptop"],
                    ),
                    host_json(
                        "aid-ws-2",
                        None,
                        Some("WS-2.NORTHWIND.EXAMPLE."),
                        Some("Windows"),
                        Some("Workstation"),
                        Some("NO"),
                        Some(now - ChronoDuration::hours(4)),
                        &[],
                        &[],
                    ),
                    host_json(
                        "aid-srv-ext-1",
                        Some("SN-SRV-EXT-1"),
                        Some("edge-web-01.northwind.example"),
                        Some("Linux"),
                        Some("Server"),
                        Some("no"),
                        Some(now - ChronoDuration::hours(1)),
                        &["grp-dmz-web"],
                        &["FalconGroupingTags/internet-facing"],
                    ),
                    host_json(
                        "aid-dc-int-1",
                        Some("SN-DC-1"),
                        Some("dc-01.corp.northwind.example"),
                        Some("Windows"),
                        Some("Domain Controller"),
                        Some("no"),
                        Some(now - ChronoDuration::hours(3)),
                        &["grp-ad-core"],
                        &["FalconGroupingTags/internal"],
                    ),
                    // Mobile Falcon sensor is explicitly out of scope.
                    host_json(
                        "aid-mobile-1",
                        Some("SN-MOB-1"),
                        Some("iphone-1"),
                        Some("iOS"),
                        Some("Mobile"),
                        Some("yes"),
                        Some(now - ChronoDuration::days(90)),
                        &[],
                        &[],
                    ),
                ],
                None,
                None,
                Some(5),
                Vec::new(),
            ))],
        );

        let roster = complete_roster(
            Provider::Intune,
            now,
            vec![
                roster_device(
                    "mdm-ws-1",
                    Some("sn-ws-1"),
                    Some("ws-1.northwind.example"),
                    Platform::Macos,
                ),
                roster_device(
                    "mdm-ws-2",
                    None,
                    Some("ws-2.northwind.example"),
                    Platform::Windows,
                ),
                // Non-computer mobile MDM device is out of scope.
                roster_device("mdm-phone-1", Some("SN-PHONE-1"), None, Platform::Ios),
            ],
        );
        let settings = edr_settings(
            Some(24),
            Some(true),
            Some(vec!["GRP-DMZ-WEB"]),
            Some(vec!["FalconGroupingTags/internet-facing"]),
        );

        let (config, collected) = run_fixture(&fake, Some(roster), settings).await;
        assert_eq!(collected.failure, None);
        assert_eq!(collected.health.state, HealthState::Verified);

        let edr = collected.receipt.edr_telemetry_coverage.as_ref().unwrap();
        let assessment = &edr.assessment;
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert!(assessment.coverage_reasons.is_empty());
        assert!(assessment.missing_parameters.is_empty());
        assert_eq!(assessment.in_scope_hosts, 4);
        assert_eq!(assessment.workstations, 2);
        assert_eq!(assessment.internet_facing_servers, 1);
        assert_eq!(assessment.non_internet_facing_servers, 1);
        assert_eq!(assessment.unclassified_servers, 0);
        assert_eq!(assessment.healthy_hosts, 4);
        assert_eq!(assessment.rfm_failing_hosts, 0);
        assert_eq!(assessment.stale_hosts, 0);
        assert_eq!(assessment.undecided_hosts, 0);
        assert_eq!(assessment.mdm_in_scope_computers, 2);
        assert_eq!(assessment.mdm_matched_computers, 2);
        assert_eq!(assessment.mdm_unmatched_computers, 0);
        assert!(assessment.unmatched_mdm_devices.is_empty());

        let by_id: BTreeMap<&str, &HostResult> = assessment
            .hosts
            .iter()
            .map(|h| (h.device_id.as_str(), h))
            .collect();
        assert_eq!(by_id["aid-ws-1"].segment, HostSegment::Workstation);
        assert_eq!(by_id["aid-ws-1"].matched_by, Some(MatchedBy::Serial));
        assert_eq!(by_id["aid-ws-2"].matched_by, Some(MatchedBy::Hostname));
        assert_eq!(
            by_id["aid-srv-ext-1"].segment,
            HostSegment::InternetFacingServer
        );
        assert_eq!(
            by_id["aid-dc-int-1"].segment,
            HostSegment::NonInternetFacingServer
        );
        assert_eq!(by_id["aid-mobile-1"].segment, HostSegment::OutOfScope);
        assert_eq!(by_id["aid-mobile-1"].standing, HostStanding::OutOfScope);

        let (check, _, _) = verify_portable(&config, &collected);
        let srv_obs = check
            .observations()
            .iter()
            .find(|obs| obs.key == "host-aid-srv-ext-1")
            .unwrap();
        assert!(srv_obs.detail.contains("ISM-1906"));
        assert!(srv_obs.detail.contains("grp-dmz-web"));
        assert!(
            srv_obs
                .detail
                .contains("FalconGroupingTags/internet-facing")
        );
        assert!(srv_obs.detail.contains("7.20.19001.0"));
    }

    #[tokio::test]
    async fn mdm_workstation_missing_falcon_sensor_fails() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host_json(
                    "aid-ws-1",
                    Some("SN-WS-1"),
                    Some("ws-1.example"),
                    Some("Mac"),
                    Some("Workstation"),
                    Some("no"),
                    Some(now - ChronoDuration::hours(1)),
                    &[],
                    &[],
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );

        let roster = complete_roster(
            Provider::JamfPro,
            now,
            vec![
                roster_device(
                    "mdm-1",
                    Some("SN-WS-1"),
                    Some("ws-1.example"),
                    Platform::Macos,
                ),
                roster_device(
                    "mdm-missing",
                    Some("SN-MISSING-2"),
                    Some("missing-laptop.example"),
                    Platform::Macos,
                ),
            ],
        );
        let settings = edr_settings(Some(24), Some(true), None, None);

        let (config, collected) = run_fixture(&fake, Some(roster.clone()), settings.clone()).await;
        let assessment = &collected
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert_eq!(assessment.mdm_unmatched_computers, 1);
        assert_eq!(assessment.unmatched_mdm_devices.len(), 1);
        assert_eq!(assessment.unmatched_mdm_devices[0].device_id, "mdm-missing");
        let (check, _, _) = verify_portable(&config, &collected);
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "mdm-unmatched-mdm-missing")
        );

        // Clean empty Falcon tenant with MDM computers also fails (not insufficient evidence).
        let empty_fake = FakeFalcon::start().await;
        empty_fake.serve_extra_endpoints_empty();
        empty_fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                Vec::new(),
                None,
                None,
                Some(0),
                Vec::new(),
            ))],
        );
        let (empty_cfg, empty_collected) = run_fixture(&empty_fake, Some(roster), settings).await;
        let empty_assessment = &empty_collected
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(empty_assessment.outcome, Outcome::Failed);
        assert_eq!(empty_assessment.mdm_unmatched_computers, 2);
        verify_portable(&empty_cfg, &empty_collected);
    }

    #[test]
    fn reduced_functionality_mode_yes_fails_and_unknown_rfm_stays_insufficient() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);

        // RFM == "yes" (with mixed case/whitespace) on a server -> Failed.
        let mut rfm_inputs = Inputs::empty(now);
        rfm_inputs.hosts = vec![
            make_host(
                "aid-ws-ok",
                Some("SN-1"),
                Some("ws-1"),
                Some("Workstation"),
                Some("no"),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
            make_host(
                "aid-srv-rfm",
                Some("SN-2"),
                Some("srv-rfm"),
                Some("Server"),
                Some(" YES "),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
        ];
        let (assessment, _, _) = verify_portable_unit(&rfm_inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(assessment.rfm_failing_hosts, 1);
        let srv = assessment
            .hosts
            .iter()
            .find(|h| h.device_id == "aid-srv-rfm")
            .unwrap();
        assert_eq!(srv.standing, HostStanding::ReducedFunctionality);

        // Missing or unexpected reduced_functionality_mode -> InsufficientEvidence (never passes).
        let mut unknown_rfm = Inputs::empty(now);
        unknown_rfm.hosts = vec![make_host(
            "aid-ws-unk",
            Some("SN-3"),
            Some("ws-unk"),
            Some("Workstation"),
            None,
            Some(now - ChronoDuration::hours(1)),
            &[],
            &[],
        )];
        let (unk_assessment, _, _) = verify_portable_unit(&unknown_rfm, &settings);
        assert_eq!(unk_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(unk_assessment.hosts[0].standing, HostStanding::RfmUnknown);
    }

    #[test]
    fn stale_last_seen_fails_exact_boundary_passes_and_offline_replay_tracks_threshold() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let mut inputs = Inputs::empty(now);
        inputs.hosts = vec![
            make_host(
                "aid-boundary",
                Some("SN-1"),
                Some("ws-boundary"),
                Some("Workstation"),
                Some("no"),
                Some(now - ChronoDuration::hours(24)),
                &[],
                &[],
            ),
            make_host(
                "aid-skew",
                Some("SN-2"),
                Some("ws-skew"),
                Some("Workstation"),
                Some("no"),
                Some(now + ChronoDuration::minutes(2)),
                &[],
                &[],
            ),
        ];

        // Exact 24h boundary + small forward clock skew -> Passed.
        let settings_24h = edr_settings(Some(24), Some(true), None, None);
        let (passed, _, _) = verify_portable_unit(&inputs, &settings_24h);
        assert_eq!(passed.outcome, Outcome::Passed);
        assert_eq!(passed.stale_hosts, 0);

        // One second past the 24h limit -> Failed.
        let mut stale_inputs = inputs.clone();
        stale_inputs.hosts[0].last_seen =
            Some(now - ChronoDuration::hours(24) - ChronoDuration::seconds(1));
        let (failed, _, _) = verify_portable_unit(&stale_inputs, &settings_24h);
        assert_eq!(failed.outcome, Outcome::Failed);
        assert_eq!(failed.stale_hosts, 1);
        assert_eq!(failed.hosts[0].standing, HostStanding::Stale);

        // Replaying the same receipt inputs under a 48h setting flips Failed -> Passed offline.
        let receipt = RuleReceipt::new(&stale_inputs, &settings_24h);
        assert_eq!(receipt.assessment.outcome, Outcome::Failed);
        let settings_48h = edr_settings(Some(48), Some(true), None, None);
        assert_eq!(
            receipt.replay(&stale_inputs, &settings_48h).outcome,
            Outcome::Passed
        );

        // Missing last_seen -> InsufficientEvidence (never passes).
        let mut missing_ts = inputs;
        missing_ts.hosts[0].last_seen = None;
        let (missing_assessment, _, _) = verify_portable_unit(&missing_ts, &settings_24h);
        assert_eq!(missing_assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            missing_assessment.hosts[0].standing,
            HostStanding::LastSeenUnknown
        );
    }

    #[test]
    fn unset_staleness_unconfirmed_xdr_and_unset_server_exposure_yield_insufficient_evidence() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let mut ws_and_server = Inputs::empty(now);
        ws_and_server.hosts = vec![
            make_host(
                "aid-ws-1",
                Some("SN-1"),
                Some("ws-1"),
                Some("Workstation"),
                Some("no"),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
            make_host(
                "aid-srv-1",
                Some("SN-2"),
                Some("srv-1"),
                Some("Server"),
                Some("no"),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
        ];

        // 1. Unset staleness limit -> InsufficientEvidence with SettingNotSet.
        let unset_hours = edr_settings(None, Some(true), Some(vec![]), None);
        let (a1, c1, _) = verify_portable_unit(&ws_and_server, &unset_hours);
        assert_eq!(a1.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a1.coverage_reasons, [CoverageReason::SettingNotSet]);
        assert_eq!(c1.blocking_settings(), [MAX_LAST_SEEN_STALENESS_HOURS.key]);
        assert!(c1.collection().coverage.complete_for_connection());

        // 2. Unset XDR entitlement -> InsufficientEvidence with SettingNotSet.
        let unset_xdr = edr_settings(Some(24), None, Some(vec![]), None);
        let (a2, c2, _) = verify_portable_unit(&ws_and_server, &unset_xdr);
        assert_eq!(a2.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a2.coverage_reasons, [CoverageReason::SettingNotSet]);
        assert_eq!(c2.blocking_settings(), [FALCON_INSIGHT_XDR_CONFIRMED.key]);
        assert!(c2.collection().coverage.complete_for_connection());

        // 3. Explicitly false XDR entitlement -> InsufficientEvidence (not SettingNotSet).
        let false_xdr = edr_settings(Some(24), Some(false), Some(vec![]), None);
        let (a3, c3, _) = verify_portable_unit(&ws_and_server, &false_xdr);
        assert_eq!(a3.outcome, Outcome::InsufficientEvidence);
        assert!(a3.missing_parameters.is_empty());
        assert!(c3.collection().coverage.complete_for_connection());
        assert!(
            c3.observations()
                .iter()
                .any(|obs| obs.key == "xdr-entitlement-unconfirmed")
        );

        // 4. Servers present + both internet-facing groups and tags unset -> InsufficientEvidence.
        let unset_exposure = edr_settings(Some(24), Some(true), None, None);
        let (a4, c4, _) = verify_portable_unit(&ws_and_server, &unset_exposure);
        assert_eq!(a4.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a4.unclassified_servers, 1);
        assert_eq!(a4.coverage_reasons, [CoverageReason::SettingNotSet]);
        assert_eq!(
            c4.blocking_settings(),
            [
                INTERNET_FACING_HOST_GROUPS.key,
                INTERNET_FACING_HOST_TAGS.key,
            ]
        );

        // 5. Workstations only + both server exposure settings unset -> Passed (unset invariance).
        let mut ws_only = Inputs::empty(now);
        ws_only.hosts = vec![ws_and_server.hosts[0].clone()];
        let (a5, _, _) = verify_portable_unit(&ws_only, &unset_exposure);
        assert_eq!(a5.outcome, Outcome::Passed);
        assert!(a5.missing_parameters.is_empty());
        assert_eq!(a5.coverage, CoverageState::Complete);

        // 6. State::None on internet_facing_host_groups classifies all servers as ISM-1907 -> Passed.
        let none_if = edr_settings(Some(24), Some(true), Some(vec![]), None);
        let (a6, _, _) = verify_portable_unit(&ws_and_server, &none_if);
        assert_eq!(a6.outcome, Outcome::Passed);
        assert_eq!(a6.internet_facing_servers, 0);
        assert_eq!(a6.non_internet_facing_servers, 1);
    }

    #[tokio::test]
    async fn external_ip_never_classifies_server_as_internet_facing_and_null_groups_tags_parse() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![json!({
                    "device_id": "aid-nat-srv",
                    "serial_number": "SN-NAT-1",
                    "hostname": "nat-backend.internal",
                    "platform_name": "Linux",
                    "product_type_desc": "Server",
                    "agent_version": "7.20.19001.0",
                    "reduced_functionality_mode": "no",
                    "last_seen": (now - ChronoDuration::hours(1)).to_rfc3339(),
                    "status": "normal",
                    "external_ip": "203.0.113.42",
                    "groups": null,
                    "tags": null
                })],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );

        let settings = edr_settings(
            Some(24),
            Some(true),
            Some(vec![]),
            Some(vec!["FalconGroupingTags/internet-facing"]),
        );
        let (config, collected) = run_fixture(&fake, None, settings).await;
        let assessment = &collected
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.internet_facing_servers, 0);
        assert_eq!(assessment.non_internet_facing_servers, 1);
        assert_eq!(
            assessment.hosts[0].segment,
            HostSegment::NonInternetFacingServer
        );
        let (check, _, _) = verify_portable(&config, &collected);
        let summary = check
            .observations()
            .iter()
            .find(|obs| obs.key == "edr-telemetry")
            .unwrap();
        assert!(
            summary
                .detail
                .contains("No MDM device roster was connected")
        );
    }

    #[tokio::test]
    async fn incomplete_mdm_roster_and_zero_assets_stay_insufficient_never_pass() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host_json(
                    "aid-ws-1",
                    Some("SN-1"),
                    Some("ws-1"),
                    Some("Mac"),
                    Some("Workstation"),
                    Some("no"),
                    Some(now - ChronoDuration::hours(1)),
                    &[],
                    &[],
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );
        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);

        // Single incomplete MDM roster -> InsufficientEvidence.
        let (config, collected) = run_fixture(
            &fake,
            Some(incomplete_roster(Provider::Jumpcloud, now)),
            settings.clone(),
        )
        .await;
        let assessment = &collected
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            assessment.coverage_reasons,
            [CoverageReason::SourceUnavailable]
        );
        assert!(!assessment.roster_complete);
        let (check, _, _) = verify_portable(&config, &collected);
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "edr-telemetry" && obs.detail.contains("JumpCloud"))
        );

        // Multi-MDM composed roster with one incomplete contributor -> InsufficientEvidence.
        let multi_incomplete = Recorded {
            provider: Provider::Intune,
            providers: vec![Provider::Intune, Provider::JamfPro],
            incomplete_providers: vec![Provider::JamfPro],
            roster: Roster {
                as_of: now,
                complete: false,
                devices: Vec::new(),
            },
        };
        let (cfg2, col2) = run_fixture(&fake, Some(multi_incomplete), settings.clone()).await;
        let a2 = &col2
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a2.outcome, Outcome::InsufficientEvidence);
        let (chk2, _, _) = verify_portable(&cfg2, &col2);
        let detail = &chk2
            .observations()
            .iter()
            .find(|obs| obs.key == "edr-telemetry")
            .unwrap()
            .detail;
        assert!(detail.contains("Jamf Pro"));
        assert!(detail.contains("Microsoft Intune"));

        // Zero in-scope assets (no MDM, empty Falcon tenant) -> InsufficientEvidence.
        let empty = Inputs::empty(now);
        let (a_empty, _, _) = verify_portable_unit(&empty, &settings);
        assert_eq!(a_empty.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_empty.in_scope_hosts, 0);
    }

    #[test]
    fn mdm_join_ambiguity_serial_reservation_and_unknown_product_type_fail_closed() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);

        // 1. Hostname fallback cannot steal a serial-claimed host; thief becomes Unmatched -> Failed.
        let mut steal_inputs = Inputs::empty(now);
        steal_inputs.roster = Some(complete_roster(
            Provider::Intune,
            now,
            vec![
                roster_device(
                    "d-owner",
                    Some("SN-CLAIMED"),
                    Some("shared.example"),
                    Platform::Macos,
                ),
                roster_device("d-thief", None, Some("shared.example"), Platform::Macos),
            ],
        ));
        steal_inputs.hosts = vec![make_host(
            "aid-claimed",
            Some("SN-CLAIMED"),
            Some("shared.example"),
            Some("Workstation"),
            Some("no"),
            Some(now - ChronoDuration::hours(1)),
            &[],
            &[],
        )];
        let (a_steal, _, _) = verify_portable_unit(&steal_inputs, &settings);
        assert_eq!(a_steal.outcome, Outcome::Failed);
        assert_eq!(a_steal.mdm_unmatched_computers, 1);
        assert_eq!(a_steal.unmatched_mdm_devices[0].device_id, "d-thief");

        // 2. Cross-computer collision on one Falcon host -> Ambiguous -> InsufficientEvidence.
        let mut collision_inputs = Inputs::empty(now);
        collision_inputs.roster = Some(complete_roster(
            Provider::Intune,
            now,
            vec![
                roster_device("d-1", Some("SN-SAME"), None, Platform::Macos),
                roster_device("d-2", Some("SN-SAME"), None, Platform::Macos),
            ],
        ));
        collision_inputs.hosts = vec![make_host(
            "aid-single",
            Some("SN-SAME"),
            None,
            Some("Workstation"),
            Some("no"),
            Some(now - ChronoDuration::hours(1)),
            &[],
            &[],
        )];
        let (a_col, _, _) = verify_portable_unit(&collision_inputs, &settings);
        assert_eq!(a_col.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_col.mdm_undecided_computers, 2);
        assert!(
            a_col
                .undecided_mdm_devices
                .iter()
                .all(|d| d.standing == RosterDeviceStanding::Ambiguous)
        );

        // 3. MDM computer with no serial/hostname and Platform::Other -> InsufficientEvidence.
        let mut undecided_mdm = Inputs::empty(now);
        undecided_mdm.roster = Some(complete_roster(
            Provider::Rippling,
            now,
            vec![
                roster_device("d-nokey", None, None, Platform::Linux),
                roster_device("d-other", Some("SN-OTHER"), None, Platform::Other),
            ],
        ));
        let (a_und, _, _) = verify_portable_unit(&undecided_mdm, &settings);
        assert_eq!(a_und.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_und.mdm_undecided_computers, 2);

        // 4. Falcon host with missing product_type_desc -> ProductTypeUnknown -> InsufficientEvidence.
        let mut unk_type = Inputs::empty(now);
        unk_type.hosts = vec![make_host(
            "aid-notype",
            Some("SN-NT"),
            Some("mystery-host"),
            None,
            Some("no"),
            Some(now - ChronoDuration::hours(1)),
            &[],
            &[],
        )];
        let (a_unk, _, _) = verify_portable_unit(&unk_type, &settings);
        assert_eq!(a_unk.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_unk.unknown_product_type_hosts, 1);
        assert_eq!(a_unk.hosts[0].standing, HostStanding::ProductTypeUnknown);
    }

    #[tokio::test]
    async fn scope_denied_403_auth_401_rate_limit_429_and_truncated_pagination_fail_closed() {
        let now = Utc::now();
        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);

        // 1. 403 Hosts: READ denied -> InsufficientEvidence (MissingPermission).
        let fake_403 = FakeFalcon::start().await;
        fake_403.serve_extra_endpoints_empty();
        fake_403.deny_hosts_scope();
        let (cfg_403, col_403) = run_fixture(&fake_403, None, settings.clone()).await;
        let a_403 = &col_403
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a_403.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_403.coverage_reasons, [CoverageReason::MissingPermission]);
        let (chk_403, _, _) = verify_portable(&cfg_403, &col_403);
        assert!(
            chk_403
                .observations()
                .iter()
                .any(|obs| obs.key == "scope-Hosts: READ")
        );

        // 2. 401 unauthorized token -> InsufficientEvidence (SourceUnavailable, NOT MissingPermission).
        let fake_401 = FakeFalcon::start().await;
        fake_401.serve_extra_endpoints_empty();
        fake_401.set(
            HOSTS_FIRST_PAGE,
            vec![Page::status(StatusCode::UNAUTHORIZED)],
        );
        let (cfg_401, col_401) = run_fixture(&fake_401, None, settings.clone()).await;
        assert_eq!(col_401.health.state, HealthState::Revoked);
        let a_401 = &col_401
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a_401.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_401.coverage_reasons, [CoverageReason::SourceUnavailable]);
        verify_portable(&cfg_401, &col_401);

        // 3. HTTP 429 beyond retry budget -> InsufficientEvidence (RateLimit).
        let fake_429 = FakeFalcon::start().await;
        fake_429.serve_extra_endpoints_empty();
        let too_many =
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS); (BACKOFF_DOUBLINGS + 3) as usize];
        fake_429.set(HOSTS_FIRST_PAGE, too_many);
        let (cfg_429, col_429) = run_fixture(&fake_429, None, settings.clone()).await;
        let a_429 = &col_429
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a_429.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_429.coverage_reasons, [CoverageReason::RateLimit]);
        verify_portable(&cfg_429, &col_429);

        // 4. Listing stopping before meta.pagination.total -> InsufficientEvidence (PaginationGap).
        let fake_trunc = FakeFalcon::start().await;
        fake_trunc.serve_extra_endpoints_empty();
        fake_trunc.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host_json(
                    "aid-only-1",
                    Some("SN-1"),
                    Some("ws-1"),
                    Some("Mac"),
                    Some("Workstation"),
                    Some("no"),
                    Some(now - ChronoDuration::hours(1)),
                    &[],
                    &[],
                )],
                None,
                None,
                Some(2),
                Vec::new(),
            ))],
        );
        let (cfg_trunc, col_trunc) = run_fixture(&fake_trunc, None, settings.clone()).await;
        let a_trunc = &col_trunc
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a_trunc.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_trunc.coverage_reasons, [CoverageReason::PaginationGap]);
        verify_portable(&cfg_trunc, &col_trunc);

        // 5. 403 on an unrelated scope (Alerts: READ) does not block EDR telemetry coverage.
        let fake_iso = FakeFalcon::start().await;
        fake_iso.serve_extra_endpoints_empty();
        fake_iso.set(
            &alerts_query_path(None),
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
        fake_iso.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host_json(
                    "aid-iso-1",
                    Some("SN-ISO-1"),
                    Some("iso-ws-1"),
                    Some("Mac"),
                    Some("Workstation"),
                    Some("no"),
                    Some(now - ChronoDuration::hours(1)),
                    &[],
                    &[],
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );
        let (cfg_iso, col_iso) = run_fixture(&fake_iso, None, settings).await;
        let a_iso = &col_iso
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(a_iso.outcome, Outcome::Passed);
        assert_eq!(a_iso.coverage, CoverageState::Complete);
        verify_portable(&cfg_iso, &col_iso);
    }

    #[tokio::test]
    async fn multi_page_next_pagination_and_transient_429_recovery_pass() {
        let now = Utc::now();
        let fake = FakeFalcon::start().await;
        fake.serve_extra_endpoints_empty();
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![
                Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "0"),
                Page::ok(hosts_page(
                    vec![host_json(
                        "aid-p1",
                        Some("SN-P1"),
                        Some("ws-p1.example"),
                        Some("Mac"),
                        Some("Workstation"),
                        Some("no"),
                        Some(now - ChronoDuration::hours(2)),
                        &[],
                        &[],
                    )],
                    Some(json!("cursor-page-2")),
                    None,
                    Some(2),
                    Vec::new(),
                )),
            ],
        );
        fake.set(
            "/devices/combined/devices/v1?limit=10000&offset=cursor-page-2",
            vec![Page::ok(hosts_page(
                vec![
                    // Duplicate from page 1 deduplicates cleanly.
                    host_json(
                        "aid-p1",
                        Some("SN-P1"),
                        Some("ws-p1.example"),
                        Some("Mac"),
                        Some("Workstation"),
                        Some("no"),
                        Some(now - ChronoDuration::hours(1)),
                        &[],
                        &[],
                    ),
                    host_json(
                        "aid-p2",
                        Some("SN-P2"),
                        Some("srv-p2.example"),
                        Some("Linux"),
                        Some("Server"),
                        Some("no"),
                        Some(now - ChronoDuration::hours(1)),
                        &["grp-public"],
                        &[],
                    ),
                ],
                None,
                None,
                Some(2),
                Vec::new(),
            ))],
        );

        let settings = edr_settings(Some(24), Some(true), Some(vec!["grp-public"]), None);
        let (config, collected) = run_fixture(&fake, None, settings).await;
        let assessment = &collected
            .receipt
            .edr_telemetry_coverage
            .as_ref()
            .unwrap()
            .assessment;
        assert_eq!(assessment.outcome, Outcome::Passed);
        assert_eq!(assessment.in_scope_hosts, 2);
        assert_eq!(assessment.workstations, 1);
        assert_eq!(assessment.internet_facing_servers, 1);
        verify_portable(&config, &collected);
    }

    #[test]
    fn large_fleet_trims_to_portable_max_bytes_and_replays_offline() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let mut inputs = Inputs::empty(now);
        let mut devices = Vec::new();
        for idx in 0..450 {
            let id = format!("aid-ws-{idx:04}");
            let serial = format!("SN-WS-{idx:04}");
            let hostname = format!("workstation-{idx:04}.corp.northwind.example");
            inputs.hosts.push(make_host(
                &id,
                Some(&serial),
                Some(&hostname),
                Some("Workstation"),
                Some(if idx == 449 { "yes" } else { "no" }),
                Some(now - ChronoDuration::hours(1)),
                &["grp-corp-workstations"],
                &["FalconGroupingTags/standard-laptop"],
            ));
            devices.push(roster_device(
                &format!("mdm-{idx:04}"),
                Some(&serial),
                Some(&hostname),
                Platform::Macos,
            ));
        }
        devices.push(roster_device(
            "mdm-unmatched-z",
            Some("SN-UNMATCHED-Z"),
            Some("missing.corp.northwind.example"),
            Platform::Windows,
        ));
        inputs.roster = Some(complete_roster(Provider::Intune, now, devices));

        let settings = edr_settings(Some(24), Some(true), None, None);
        let (assessment, check, verified) = verify_portable_unit(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::Failed);
        assert_eq!(verified.outcome, ContractOutcome::Failed);
        let keys: Vec<&str> = check
            .observations()
            .iter()
            .map(|obs| obs.key.as_str())
            .collect();
        // Priority-0 failing items stay ahead of healthy hosts and trimming records omission note.
        assert!(keys.contains(&"mdm-unmatched-mdm-unmatched-z"));
        assert!(keys.contains(&"host-aid-ws-0449"));
        assert!(keys.contains(&"edr-items-not-listed"));
    }

    #[test]
    fn tampered_judged_inputs_and_nonconforming_settings_are_refused_by_judge() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let valid_settings = edr_settings(Some(24), Some(true), Some(vec!["grp-dmz"]), None);
        let base = JudgedInputs {
            judged: true,
            total_in_scope_hosts: 2,
            workstation_hosts: 1,
            internet_facing_servers: 1,
            non_internet_facing_servers: 0,
            unclassified_servers: 0,
            unknown_product_type_hosts: 0,
            rfm_yes_hosts: 0,
            rfm_no_hosts: 2,
            rfm_unknown_hosts: 0,
            hosts_with_last_seen: 2,
            hosts_missing_last_seen: 0,
            hosts_future_last_seen: 0,
            oldest_last_seen: Some(now - ChronoDuration::hours(2)),
            mdm_matched_computers: 1,
            mdm_unmatched_computers: 0,
            mdm_undecided_computers: 0,
        };
        assert!(base.consistent(now));

        let replay = |judged_inputs: &JudgedInputs, settings: &Settings| {
            let judged_value = serde_json::to_value(judged_inputs).unwrap();
            let judged = Judged {
                settings: settings.clone(),
                judged: &judged_value,
                finished_at: now,
            };
            (JUDGE.judge)(&judged)
        };
        assert_eq!(
            replay(&base, &valid_settings),
            Some(ContractOutcome::Passed)
        );

        // 1. Overflow in segment sum.
        let mut overflow = base.clone();
        overflow.workstation_hosts = u32::MAX;
        assert!(!overflow.consistent(now));
        assert_eq!(replay(&overflow, &valid_settings), None);

        // 2. RFM sum mismatch.
        let mut bad_rfm = base.clone();
        bad_rfm.rfm_no_hosts = 1;
        assert!(!bad_rfm.consistent(now));
        assert_eq!(replay(&bad_rfm, &valid_settings), None);

        // 3. oldest_last_seen omitted while hosts_with_last_seen > 0.
        let mut bad_ts = base.clone();
        bad_ts.oldest_last_seen = None;
        assert!(!bad_ts.consistent(now));
        assert_eq!(replay(&bad_ts, &valid_settings), None);

        // 4. Classified server recorded when exposure settings are unset.
        let unset_exposure = edr_settings(Some(24), Some(true), None, None);
        assert_eq!(replay(&base, &unset_exposure), None);

        // 5. Unclassified server recorded when exposure settings are confirmed.
        let mut bad_unclassified = base.clone();
        bad_unclassified.internet_facing_servers = 0;
        bad_unclassified.unclassified_servers = 1;
        assert!(bad_unclassified.consistent(now));
        assert_eq!(replay(&bad_unclassified, &valid_settings), None);

        // 6. Unnormalized settings (uppercase boolean / uppercase group) rejected by conforms().
        let bad_settings = Settings::new(vec![
            Setting {
                key: MAX_LAST_SEEN_STALENESS_HOURS.key.to_owned(),
                label: MAX_LAST_SEEN_STALENESS_HOURS.label.to_owned(),
                state: SettingState::Operator {
                    value: SettingValue::Label {
                        label: "24".to_owned(),
                    },
                },
            },
            Setting {
                key: FALCON_INSIGHT_XDR_CONFIRMED.key.to_owned(),
                label: FALCON_INSIGHT_XDR_CONFIRMED.label.to_owned(),
                state: SettingState::Operator {
                    value: SettingValue::Label {
                        label: "TRUE".to_owned(),
                    },
                },
            },
            Setting {
                key: INTERNET_FACING_HOST_GROUPS.key.to_owned(),
                label: INTERNET_FACING_HOST_GROUPS.label.to_owned(),
                state: SettingState::None,
            },
            Setting {
                key: INTERNET_FACING_HOST_TAGS.key.to_owned(),
                label: INTERNET_FACING_HOST_TAGS.label.to_owned(),
                state: SettingState::Unset,
            },
        ]);
        assert_eq!(replay(&base, &bad_settings), None);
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
    async fn no_oauth_secret_or_bearer_token_appears_in_logs_receipts_or_checks() {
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
                    "aid-sec-1",
                    Some("SN-SEC-1"),
                    Some("sec-ws-1"),
                    Some("Mac"),
                    Some("Workstation"),
                    Some("no"),
                    Some(now - ChronoDuration::hours(1)),
                    &[],
                    &[],
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            ))],
        );

        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);
        let (config, collected) = run_fixture(&fake, None, settings).await;
        let (check, bundle, _) = verify_portable(&config, &collected);

        let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
        let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
        let check_json = serde_json::to_string(&check).unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        let debug_config = format!("{config:?}");

        let mut secrets = fake.secrets();
        secrets.push(CLIENT_SECRET.to_owned());
        secrets.push(ACCESS_TOKEN.to_owned());
        assert!(!secrets.is_empty());

        for secret in &secrets {
            assert!(!logs.contains(secret), "secret leaked into tracing logs");
            assert!(
                !receipt_json.contains(secret),
                "secret leaked into receipt JSON"
            );
            assert!(
                !check_json.contains(secret),
                "secret leaked into CheckResult JSON"
            );
            assert!(
                !bundle_json.contains(secret),
                "secret leaked into portable bundle JSON"
            );
            assert!(
                !debug_config.contains(secret),
                "secret leaked into Config Debug"
            );
        }
    }

    #[test]
    fn far_future_timestamps_do_not_mask_stale_fleets_scans_or_evaluations() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let far_future = Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0).unwrap();
        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);

        // 1. Healthy host + corrupt 2099 host yields InsufficientEvidence (never Passed).
        let mut healthy_plus_future = Inputs::empty(now);
        healthy_plus_future.hosts = vec![
            make_host(
                "aid-healthy",
                Some("SN-1"),
                Some("ws-healthy"),
                Some("Workstation"),
                Some("no"),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
            make_host(
                "aid-future",
                Some("SN-2"),
                Some("ws-future"),
                Some("Workstation"),
                Some("no"),
                Some(far_future),
                &[],
                &[],
            ),
        ];
        let (a_hf, _, _) = verify_portable_unit(&healthy_plus_future, &settings);
        assert_eq!(a_hf.outcome, Outcome::InsufficientEvidence);
        assert_eq!(a_hf.hosts_future_last_seen, 1);
        let future_host = a_hf
            .hosts
            .iter()
            .find(|h| h.device_id == "aid-future")
            .unwrap();
        assert_eq!(future_host.standing, HostStanding::LastSeenUnknown);

        // 2. Stale 45d host + corrupt 2099 host yields Failed (definite stale failure takes
        //    precedence).
        let mut stale_plus_future = Inputs::empty(now);
        stale_plus_future.hosts = vec![
            make_host(
                "aid-stale",
                Some("SN-3"),
                Some("ws-stale"),
                Some("Workstation"),
                Some("no"),
                Some(now - ChronoDuration::days(45)),
                &[],
                &[],
            ),
            make_host(
                "aid-future",
                Some("SN-4"),
                Some("ws-future"),
                Some("Workstation"),
                Some("no"),
                Some(far_future),
                &[],
                &[],
            ),
        ];
        let (a_sf, _, _) = verify_portable_unit(&stale_plus_future, &settings);
        assert_eq!(a_sf.outcome, Outcome::Failed);
        assert_eq!(a_sf.stale_hosts, 1);
        assert_eq!(a_sf.hosts_future_last_seen, 1);

        // 3. RFM == "yes" with corrupt 2099 last_seen still fails as ReducedFunctionality.
        let mut rfm_future = Inputs::empty(now);
        rfm_future.hosts = vec![make_host(
            "aid-rfm-future",
            Some("SN-5"),
            Some("ws-rfm-future"),
            Some("Workstation"),
            Some("yes"),
            Some(far_future),
            &[],
            &[],
        )];
        let (a_rfm, _, _) = verify_portable_unit(&rfm_future, &settings);
        assert_eq!(a_rfm.outcome, Outcome::Failed);
        assert_eq!(a_rfm.hosts[0].standing, HostStanding::ReducedFunctionality);
        assert_eq!(a_rfm.hosts_future_last_seen, 1);

        // 4. Small +2 min NTP clock skew still passes.
        let mut skew_ok = Inputs::empty(now);
        skew_ok.hosts = vec![make_host(
            "aid-skew",
            Some("SN-6"),
            Some("ws-skew"),
            Some("Workstation"),
            Some("no"),
            Some(now + MAX_CLOCK_SKEW),
            &[],
            &[],
        )];
        let (a_skew, _, _) = verify_portable_unit(&skew_ok, &settings);
        assert_eq!(a_skew.outcome, Outcome::Passed);
        assert_eq!(a_skew.hosts_future_last_seen, 0);

        // 5. Portable replay rejects tampered JudgedInputs carrying a future oldest_last_seen.
        let tampered = JudgedInputs {
            judged: true,
            total_in_scope_hosts: 1,
            workstation_hosts: 1,
            rfm_no_hosts: 1,
            hosts_with_last_seen: 1,
            oldest_last_seen: Some(far_future),
            ..JudgedInputs::default()
        };
        assert!(!tampered.consistent(now));
        let tampered_json = serde_json::to_value(&tampered).unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings,
                judged: &tampered_json,
                finished_at: now,
            }),
            None
        );
    }

    #[test]
    fn judge_edr_rejects_internet_facing_servers_when_exposure_selectors_are_empty() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let tampered_if_server = JudgedInputs {
            judged: true,
            total_in_scope_hosts: 1,
            internet_facing_servers: 1,
            rfm_no_hosts: 1,
            hosts_with_last_seen: 1,
            oldest_last_seen: Some(now - ChronoDuration::hours(1)),
            ..JudgedInputs::default()
        };
        assert!(tampered_if_server.consistent(now));
        let tampered_json = serde_json::to_value(&tampered_if_server).unwrap();

        // Reject when both selectors are empty (State::None / State::Unset combinations).
        for (groups, tags) in [
            (Some(vec![]), None),
            (None, Some(vec![])),
            (Some(vec![]), Some(vec![])),
            (None, None),
        ] {
            let empty_selectors = edr_settings(Some(24), Some(true), groups, tags);
            let outcome = (JUDGE.judge)(&Judged {
                settings: empty_selectors,
                judged: &tampered_json,
                finished_at: now,
            });
            assert_eq!(outcome, None);
        }

        // Valid non-internet-facing server with State::None exposure selector still replays Passed.
        let valid_internal_server = JudgedInputs {
            judged: true,
            total_in_scope_hosts: 1,
            non_internet_facing_servers: 1,
            rfm_no_hosts: 1,
            hosts_with_last_seen: 1,
            oldest_last_seen: Some(now - ChronoDuration::hours(1)),
            ..JudgedInputs::default()
        };
        let valid_json = serde_json::to_value(&valid_internal_server).unwrap();
        assert_eq!(
            (JUDGE.judge)(&Judged {
                settings: edr_settings(Some(24), Some(true), Some(vec![]), None),
                judged: &valid_json,
                finished_at: now,
            }),
            Some(ContractOutcome::Passed)
        );

        // Even when an MDM roster is connected, CATALOG.resource_scope and the `edr-telemetry`
        // observation disclose that servers are evaluated from enrolled Falcon hosts only.
        assert!(
            CATALOG
                .resource_scope
                .contains("enrolled Falcon hosts only")
        );
        let mut mdm_with_server = Inputs::empty(now);
        mdm_with_server.roster = Some(complete_roster(
            Provider::Intune,
            now,
            vec![roster_device(
                "mdm-ws-1",
                Some("SN-WS-1"),
                Some("ws-1.example"),
                Platform::Macos,
            )],
        ));
        mdm_with_server.hosts = vec![
            make_host(
                "aid-ws-1",
                Some("SN-WS-1"),
                Some("ws-1.example"),
                Some("Workstation"),
                Some("no"),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
            make_host(
                "aid-srv-1",
                Some("SN-SRV-1"),
                Some("srv-1.example"),
                Some("Server"),
                Some("no"),
                Some(now - ChronoDuration::hours(1)),
                &[],
                &[],
            ),
        ];
        let settings = edr_settings(Some(24), Some(true), Some(vec![]), None);
        let (assessment, check, _) = verify_portable_unit(&mdm_with_server, &settings);
        assert_eq!(assessment.outcome, Outcome::Passed);
        let summary = check
            .observations()
            .iter()
            .find(|obs| obs.key == "edr-telemetry")
            .unwrap();
        assert!(summary.detail.contains("enrolled Falcon hosts only"));
        assert!(
            summary
                .detail
                .contains("not reconciled against an external cloud or server inventory")
        );
    }
}
