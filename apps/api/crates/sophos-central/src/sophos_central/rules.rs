//! Sophos Central sensor coverage rule as pure functions of what one run read.
//!
//! A stored receipt carries every input (including the device roster snapshot read when the run
//! started) and the operator parameters used, and each recorded check carries its operator
//! settings and compact judged inputs (`JudgedInputs`), so both [`Receipt::replay`] and
//! connector-check replay reproduce the verdict offline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::roster_join::{self, MatchCandidate, NormalizedComputer};
use super::{Failure, rule_support};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        health::{HealthChange, HealthState},
        portable::{Judge, Judged},
        rebuilt_coverage,
    },
    device_roster::{self, Platform},
    test_settings::{
        self, Kind, Parameter, RuleParameterInput, RuleParameters, Settings, State as SettingState,
    },
};

/// Narrowest Sophos Central built-in role required to read `/whoami/v1` and
/// `/endpoint/v1/endpoints`. (`Service Principal Audit Log` exists for audit logs only.)
/// Source: <https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/GlobalSettings/AccessControl/APICredentials/index.html>
pub const SERVICE_PRINCIPAL_READ_ONLY_ROLE: &str = "Service Principal Read-Only";
pub const SCOPES: [&str; 1] = [SERVICE_PRINCIPAL_READ_ONLY_ROLE];

pub const RULE_ID: &str = "sophos-central-sensor-coverage";
pub const RULE_VERSION: &str = "sophos-central-sensor-coverage@1";
pub const TARGET_ID: &str = "sophos-central";
pub const TARGET_NAME: &str = "Sophos Central";
pub const SOURCE: &str = "Sophos Central API";
pub const COLLECTOR_VERSION: &str = "sophos-central-collector@1";

/// Research parameter names reported in `missing_parameters` and observations.
pub(crate) const MAX_DAYS_PARAMETER: &str = "maxDaysSinceLastSeen";
pub(crate) const MAX_WITHOUT_SERIAL_PARAMETER: &str = "maxComputersWithoutSerial";
pub(crate) const EXCLUDED_SERIALS_PARAMETER: &str = "excludedSerialNumbers";

pub const RULE: RuleIdentity = RuleIdentity {
    id: RULE_ID,
    version: RULE_VERSION,
    provider: Provider::SophosCentral,
    permissions: &SCOPES,
    check_prefix: "sophos-central-sensor-coverage",
    record_addressed: true,
    title: "Sophos Central endpoint protection coverage of managed computers",
    statement: "Every managed computer on the workspace's device roster (excluding operator-approved serial numbers) must match a healthy Sophos Central endpoint whose lastSeenAt timestamp is within the operator's window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "The managed computers of the workspace's recorded device roster matched against the endpoints of one Sophos Central tenant.",
    how_to_fix: "Install the Sophos Central endpoint agent on the listed computers, resolve any unhealthy endpoint status in Sophos Central, and confirm each computer reports in. Where a device's last contact is dated in the future, check the clock of the server that runs Open Compliance first, then the device's own clock, and let the device report again. When evidence is insufficient, create API credentials with the built-in Service Principal Read-Only role under Global Settings > Access Control, connect a device connector with a complete device listing, configure this test's settings, and run the check again.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists every endpoint in the Sophos Central tenant (GET /endpoint/v1/endpoints) and joins them against the managed computers in the workspace's latest device roster by serial number, falling back to exact hostname, checking each matched endpoint's health.overall status and lastSeenAt timestamp against the operator's window.",
        passes_when: "Both the Sophos Central endpoint listing and the device roster were read in full, at least one computer is in scope, the missing-serial limit and last-seen window are satisfied, and every in-scope managed computer (excluding operator-approved serial numbers) matches a Sophos Central endpoint with health overall good and lastSeenAt within the operator's window.",
        fails_when: "Both the Sophos Central endpoint listing and the device roster were read in full, settings allow deciding, and an in-scope managed computer has no matching Sophos Central endpoint, matches an endpoint whose health overall is bad or suspicious, or has lastSeenAt older than the operator's window.",
        insufficient_when: "The API credentials lack the Service Principal Read-Only role or were refused/expired, an endpoint listing page fails, loops, truncates or exceeds the 429 retry budget, no device connector has recorded a complete device roster, required operator settings are unset or invalid, more computers than allowed lack a serial number, a computer cannot be matched unambiguously or has an unknown platform, unknown health, or a missing or future lastSeenAt, or no computer is in scope.",
        ..RuleVersion::BASE
    }],
};

/// Longest time since an endpoint's `lastSeenAt` for the sensor to count as reporting. No default
/// is stated by Sophos, so it starts unset.
pub const MAX_DAYS_SINCE_LAST_SEEN: Parameter = Parameter {
    key: "max_days_since_last_seen",
    label: "Last-seen window",
    description: "Longest whole number of days since a Sophos Central endpoint's lastSeenAt timestamp for its sensor to count as reporting.",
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

/// All operator parameters of the Sophos Central sensor coverage rule.
pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MAX_DAYS_SINCE_LAST_SEEN,
        MAX_COMPUTERS_WITHOUT_SERIAL,
        EXCLUDED_SERIAL_NUMBERS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[];

/// Offline replay judge for [`RULE`].
pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_endpoints,
};

/// Why the Sophos Central endpoint listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SophosCentralSourceError)]
pub enum SourceError {
    /// Sophos refused the client credentials or bearer token (`401`).
    Authentication,
    /// The API credential lacks the `Service Principal Read-Only` tenant role (`403` or non-tenant credential).
    RoleDenied,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// A later page failed, `pages` metadata was absent, a cursor repeated, or the listing ended
    /// before `pages.items` / `pages.total`.
    PaginationGap,
    /// Network error, timeout, or 5xx from Sophos Central.
    Unavailable,
    /// Unreadable JSON body, untrusted `dataRegion`, or missing required identity fields.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a Sophos Central API error to a contract [`CoverageReason`]. Expired or invalid
/// credentials (`Authentication`) are never classified as `MissingPermission`.
pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::RoleDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

/// Derives connection health from the Sophos Central API outcome of a run.
///
/// Missing or incomplete device rosters leave Sophos Central health `Verified` because Sophos
/// Central itself answered in full. Expired or removed credentials (`Authentication`,
/// `SecretUnreadable`, `TokenRefused`) record `Revoked` with `reason: None`.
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
    match inputs.endpoints_error {
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(error)),
        },
    }
}

/// Operator settings resolved for [`PARAMETERS`]. All parameters start unset (`None`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralParameters)]
pub struct Parameters {
    /// Longest whole number of days since `lastSeenAt`; null while unset.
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

/// One Sophos Central endpoint as returned by `GET /endpoint/v1/endpoints`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralEndpoint)]
pub struct Endpoint {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_type: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_is_server: Option<bool>,
    #[schema(required = true)]
    pub os_platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    #[schema(required = true)]
    pub health_overall: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threats_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services_status: Option<String>,
    #[schema(required = true)]
    pub last_seen_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper_protection_enabled: Option<bool>,
}

/// Everything one run read from Sophos Central and the workspace's recorded device roster.
/// Stored in full in `sophos_central_runs.receipt` for offline replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub tenant_id: Option<String>,
    #[schema(required = true)]
    pub data_region: Option<String>,
    #[schema(required = true)]
    pub roster: Option<device_roster::Recorded>,
    pub endpoints: Vec<Endpoint>,
    #[schema(required = true)]
    pub endpoints_error: Option<SourceError>,
    /// Roles Sophos Central refused (such as `"Service Principal Read-Only"`).
    pub missing_roles: Vec<String>,
}

impl Inputs {
    pub fn empty(observed_at: DateTime<Utc>) -> Self {
        Self {
            observed_at,
            tenant_id: None,
            data_region: None,
            roster: None,
            endpoints: Vec::new(),
            endpoints_error: None,
            missing_roles: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SophosCentralOutcome)]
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

/// How a roster computer was matched to a Sophos Central endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SophosCentralMatchedBy)]
pub enum MatchedBy {
    Serial,
    Hostname,
}

/// What the rule established for one device on the roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SophosCentralComputerStanding)]
pub enum Standing {
    /// In-scope managed computer matched a healthy (`good`) endpoint seen within the window.
    Covered,
    /// Matched a Sophos Central endpoint whose `health.overall` is `bad` or `suspicious`.
    Unhealthy,
    /// Matched a healthy Sophos Central endpoint whose `lastSeenAt` is older than the window.
    Stale,
    /// In-scope managed computer had a match key but matched no Sophos Central endpoint.
    Unmatched,
    /// Multiple Sophos endpoints matched, or multiple computers collided on one endpoint.
    Ambiguous,
    /// Matched a Sophos endpoint whose `health.overall` is missing or unrecognized.
    HealthUnknown,
    /// Matched a healthy Sophos endpoint whose `lastSeenAt` timestamp is missing or unparseable.
    LastSeenUnknown,
    /// In-scope managed computer has neither serial number nor hostname.
    NoMatchKey,
    /// Device has an unmapped or missing platform (`Platform::Other`).
    PlatformUnknown,
    /// Excluded by `excludedSerialNumbers`.
    Excluded,
    /// Explicitly non-computer mobile or browser-OS device (iOS, iPadOS, Android, ChromeOS).
    OutOfScope,
    /// Matched a healthy Sophos endpoint, but `maxDaysSinceLastSeen` is not set.
    NotDecided,
}

impl Standing {
    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::Ambiguous
                | Self::HealthUnknown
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
#[schema(as = SophosCentralComputerResult)]
pub struct ComputerResult {
    pub device_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    pub platform: Platform,
    #[schema(required = true)]
    pub matched_endpoint_id: Option<String>,
    #[schema(required = true)]
    pub matched_by: Option<MatchedBy>,
    #[schema(required = true)]
    pub health_overall: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threats_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper_protection_enabled: Option<bool>,
    #[schema(required = true)]
    pub last_seen_at: Option<DateTime<Utc>>,
    pub standing: Standing,
    pub reason: String,
}

/// A Sophos Central endpoint that matched no in-scope managed computer on the roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralUnmatchedEndpoint)]
pub struct UnmatchedEndpoint {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub os_platform: Option<String>,
    #[schema(required = true)]
    pub health_overall: Option<String>,
    #[schema(required = true)]
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// Full assessment stored in the receipt and returned on the connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralAssessment)]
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
    pub unhealthy: u32,
    pub stale: u32,
    pub unmatched: u32,
    pub undecided: u32,
    pub excluded: u32,
    pub without_serial: u32,
    pub computers: Vec<ComputerResult>,
    /// Device IDs of in-scope computers that matched no Sophos Central endpoint.
    pub unmatched_computers: Vec<String>,
    /// Sophos Central endpoints that matched no in-scope computer.
    pub unmatched_endpoints: Vec<UnmatchedEndpoint>,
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
    pub matched_healthy_with_serial: u32,
    pub oldest_healthy_with_serial_last_seen: Option<DateTime<Utc>>,
    pub matched_healthy_without_serial: u32,
    pub oldest_healthy_without_serial_last_seen: Option<DateTime<Utc>>,
    pub unhealthy_with_serial: u32,
    pub unhealthy_without_serial: u32,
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
                && self.matched_healthy_with_serial == 0
                && self.oldest_healthy_with_serial_last_seen.is_none()
                && self.matched_healthy_without_serial == 0
                && self.oldest_healthy_without_serial_last_seen.is_none()
                && self.unhealthy_with_serial == 0
                && self.unhealthy_without_serial == 0
                && self.unmatched_with_serial == 0
                && self.unmatched_without_serial == 0
                && self.undecided == 0;
        }
        if (self.matched_healthy_with_serial > 0)
            != self.oldest_healthy_with_serial_last_seen.is_some()
            || (self.matched_healthy_without_serial > 0)
                != self.oldest_healthy_without_serial_last_seen.is_some()
        {
            return false;
        }
        let Some(decided_without_serial) = self
            .matched_healthy_without_serial
            .checked_add(self.unhealthy_without_serial)
            .and_then(|n| n.checked_add(self.unmatched_without_serial))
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
            .and_then(|n| n.checked_add(self.matched_healthy_with_serial))
            .and_then(|n| n.checked_add(self.matched_healthy_without_serial))
            .and_then(|n| n.checked_add(self.unhealthy_with_serial))
            .and_then(|n| n.checked_add(self.unhealthy_without_serial))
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
            .checked_add(self.matched_healthy_with_serial)?
            .checked_add(self.matched_healthy_without_serial)?
            .checked_add(self.unhealthy_with_serial)?
            .checked_add(self.unhealthy_without_serial)?
            .checked_add(self.unmatched_with_serial)?
            .checked_add(self.unmatched_without_serial)?
            .checked_add(self.undecided)?;
        let stale_with_serial = self
            .oldest_healthy_with_serial_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > window);
        let stale_without_serial = self
            .oldest_healthy_without_serial_last_seen
            .is_some_and(|last_seen| observed_at - last_seen > window);
        let failing_without_serial = self.unmatched_without_serial > 0
            || self.unhealthy_without_serial > 0
            || stale_without_serial;
        let failing_with_serial =
            self.unmatched_with_serial > 0 || self.unhealthy_with_serial > 0 || stale_with_serial;
        let has_undecided = self.unknown_platform > 0 || self.undecided > 0 || in_scope == 0;
        Some(if parameters.excluded_serial_numbers.is_none() {
            if failing_without_serial {
                ContractOutcome::Failed
            } else if failing_with_serial || has_undecided {
                ContractOutcome::InsufficientEvidence
            } else {
                ContractOutcome::Passed
            }
        } else if failing_without_serial || failing_with_serial {
            ContractOutcome::Failed
        } else if has_undecided {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointHealth {
    Good,
    Unhealthy,
    Unknown,
}

impl EndpointHealth {
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) if s.eq_ignore_ascii_case("good") => Self::Good,
            Some(s) if s.eq_ignore_ascii_case("bad") || s.eq_ignore_ascii_case("suspicious") => {
                Self::Unhealthy
            }
            _ => Self::Unknown,
        }
    }
}

/// One record per ID, last occurrence winning. Returned deterministically ordered by ID.
pub(crate) fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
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

    if let Some(error) = inputs.endpoints_error {
        let coverage = Coverage::interrupted(!inputs.endpoints.is_empty(), coverage_reason(error));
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
                unhealthy: 0,
                stale: 0,
                unmatched: 0,
                undecided: 0,
                excluded: 0,
                without_serial: 0,
                computers: Vec::new(),
                unmatched_computers: Vec::new(),
                unmatched_endpoints: Vec::new(),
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
                unhealthy: 0,
                stale: 0,
                unmatched: 0,
                undecided: 0,
                excluded: 0,
                without_serial: 0,
                computers: Vec::new(),
                unmatched_computers: Vec::new(),
                unmatched_endpoints: Vec::new(),
            },
            JudgedInputs::default(),
        );
    };

    let endpoints = latest_by_id(&inputs.endpoints, |ep| &ep.id);
    let excluded_set: BTreeSet<&str> = parameters
        .excluded_serial_numbers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    let roster_devices = latest_by_id(&recorded.roster.devices, |device| &device.id);

    let mut judged = JudgedInputs {
        judged: true,
        ..JudgedInputs::default()
    };
    let mut computer_results: Vec<ComputerResult> = Vec::new();
    let mut candidates: Vec<NormalizedComputer<'_>> = Vec::new();

    for &device in &roster_devices {
        if device.platform.is_non_computer() {
            computer_results.push(ComputerResult {
                device_id: device.id.clone(),
                serial_number: device.serial_number.clone(),
                hostname: device.hostname.clone(),
                platform: device.platform,
                matched_endpoint_id: None,
                matched_by: None,
                health_overall: None,
                threats_status: None,
                services_status: None,
                tamper_protection_enabled: None,
                last_seen_at: None,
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
                matched_endpoint_id: None,
                matched_by: None,
                health_overall: None,
                threats_status: None,
                services_status: None,
                tamper_protection_enabled: None,
                last_seen_at: None,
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
                matched_endpoint_id: None,
                matched_by: None,
                health_overall: None,
                threats_status: None,
                services_status: None,
                tamper_protection_enabled: None,
                last_seen_at: None,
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

    let matches = roster_join::match_computers(&endpoints, &roster_devices, &candidates);
    let window = parameters
        .max_days_since_last_seen
        .and_then(|days| Duration::try_days(i64::from(days)));
    let mut matched_endpoint_ids: BTreeSet<&str> = BTreeSet::new();
    let mut unmatched_computers: Vec<String> = Vec::new();

    for (computer, resolved) in candidates.iter().zip(matches) {
        let has_serial = computer.norm_serial.is_some();
        match resolved {
            MatchCandidate::Matched(endpoint, matched_by) => {
                matched_endpoint_ids.insert(endpoint.id.as_str());
                let health = EndpointHealth::parse(endpoint.health_overall.as_deref());
                let future_last_seen = endpoint
                    .last_seen_at
                    .is_some_and(|seen| device_roster::is_future_contact(seen, inputs.observed_at));
                let (standing, reason) = match health {
                    EndpointHealth::Unhealthy => {
                        if has_serial {
                            judged.unhealthy_with_serial =
                                judged.unhealthy_with_serial.saturating_add(1);
                        } else {
                            judged.unhealthy_without_serial =
                                judged.unhealthy_without_serial.saturating_add(1);
                        }
                        let overall = endpoint.health_overall.as_deref().unwrap_or("unhealthy");
                        (
                            Standing::Unhealthy,
                            format!(
                                "Matched a Sophos Central endpoint reporting unhealthy status ({overall})."
                            ),
                        )
                    }
                    EndpointHealth::Unknown => {
                        judged.undecided = judged.undecided.saturating_add(1);
                        let standing = if window.is_none() {
                            Standing::NotDecided
                        } else {
                            Standing::HealthUnknown
                        };
                        (
                            standing,
                            "Matched a Sophos Central endpoint whose health.overall status is missing or unrecognized."
                                .to_owned(),
                        )
                    }
                    EndpointHealth::Good => {
                        match endpoint.last_seen_at.filter(|_| !future_last_seen) {
                            Some(last_seen) => {
                                if has_serial {
                                    judged.matched_healthy_with_serial =
                                        judged.matched_healthy_with_serial.saturating_add(1);
                                    judged.oldest_healthy_with_serial_last_seen = Some(
                                        judged
                                            .oldest_healthy_with_serial_last_seen
                                            .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                    );
                                } else {
                                    judged.matched_healthy_without_serial =
                                        judged.matched_healthy_without_serial.saturating_add(1);
                                    judged.oldest_healthy_without_serial_last_seen = Some(
                                        judged
                                            .oldest_healthy_without_serial_last_seen
                                            .map_or(last_seen, |oldest| oldest.min(last_seen)),
                                    );
                                }
                                match window {
                                Some(window) => {
                                    if inputs.observed_at - last_seen <= window {
                                        (
                                            Standing::Covered,
                                            "Matched a healthy Sophos Central endpoint reporting within the last-seen window."
                                                .to_owned(),
                                        )
                                    } else {
                                        (
                                            Standing::Stale,
                                            "Matched a Sophos Central endpoint whose lastSeenAt is older than the last-seen window."
                                                .to_owned(),
                                        )
                                    }
                                }
                                None => (
                                    Standing::NotDecided,
                                    "Matched a healthy Sophos Central endpoint, waiting for maxDaysSinceLastSeen to be set."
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
                                    "Matched a healthy Sophos Central endpoint with no usable lastSeenAt; maxDaysSinceLastSeen is also unset."
                                    .to_owned()
                                } else if future_last_seen {
                                    "Matched a healthy Sophos Central endpoint whose lastSeenAt timestamp is in the future, so it does not say when the endpoint last reported."
                                    .to_owned()
                                } else {
                                    "Matched a healthy Sophos Central endpoint whose lastSeenAt timestamp is missing or unreadable."
                                    .to_owned()
                                };
                                (standing, reason)
                            }
                        }
                    }
                };
                computer_results.push(ComputerResult {
                    device_id: computer.device.id.clone(),
                    serial_number: computer.device.serial_number.clone(),
                    hostname: computer.device.hostname.clone(),
                    platform: computer.device.platform,
                    matched_endpoint_id: Some(endpoint.id.clone()),
                    matched_by: Some(matched_by),
                    health_overall: endpoint.health_overall.clone(),
                    threats_status: endpoint.threats_status.clone(),
                    services_status: endpoint.services_status.clone(),
                    tamper_protection_enabled: endpoint.tamper_protection_enabled,
                    last_seen_at: endpoint.last_seen_at,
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
                    matched_endpoint_id: None,
                    matched_by: None,
                    health_overall: None,
                    threats_status: None,
                    services_status: None,
                    tamper_protection_enabled: None,
                    last_seen_at: None,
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
                    matched_endpoint_id: None,
                    matched_by: None,
                    health_overall: None,
                    threats_status: None,
                    services_status: None,
                    tamper_protection_enabled: None,
                    last_seen_at: None,
                    standing: Standing::NoMatchKey,
                    reason: "Managed computer has neither a serial number nor a hostname to match against Sophos Central."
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
                    matched_endpoint_id: None,
                    matched_by: None,
                    health_overall: None,
                    threats_status: None,
                    services_status: None,
                    tamper_protection_enabled: None,
                    last_seen_at: None,
                    standing: Standing::Unmatched,
                    reason: "No matching Sophos Central endpoint was found.".to_owned(),
                });
            }
        }
    }

    computer_results
        .sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));
    unmatched_computers.sort();

    let mut unmatched_endpoints: Vec<UnmatchedEndpoint> = endpoints
        .into_iter()
        .filter(|ep| !matched_endpoint_ids.contains(ep.id.as_str()))
        .map(|ep| UnmatchedEndpoint {
            id: ep.id.clone(),
            endpoint_type: ep.endpoint_type.clone(),
            serial_number: ep.serial_number.clone(),
            hostname: ep.hostname.clone(),
            os_platform: ep.os_platform.clone(),
            health_overall: ep.health_overall.clone(),
            last_seen_at: ep.last_seen_at,
        })
        .collect();
    unmatched_endpoints.sort_by(|a, b| (&a.hostname, &a.id).cmp(&(&b.hostname, &b.id)));

    let count = |pred: fn(Standing) -> bool| -> u32 {
        computer_results
            .iter()
            .filter(|computer| pred(computer.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let covered = count(|standing| standing == Standing::Covered);
    let unhealthy = count(|standing| standing == Standing::Unhealthy);
    let stale = count(|standing| standing == Standing::Stale);
    let unmatched = count(|standing| standing == Standing::Unmatched);
    let undecided = count(Standing::is_undecided);
    let excluded = count(|standing| standing == Standing::Excluded);
    let in_scope = covered
        .saturating_add(unhealthy)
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
            .oldest_healthy_without_serial_last_seen
            .is_some_and(|last_seen| inputs.observed_at - last_seen > window);
        let stale_with_serial = judged
            .oldest_healthy_with_serial_last_seen
            .is_some_and(|last_seen| inputs.observed_at - last_seen > window);
        if judged.unmatched_without_serial == 0
            && judged.unhealthy_without_serial == 0
            && !stale_without_serial
            && (judged.unmatched_with_serial > 0
                || judged.unhealthy_with_serial > 0
                || stale_with_serial)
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
            unhealthy,
            stale,
            unmatched,
            undecided,
            excluded,
            without_serial: judged.without_serial,
            computers: computer_results,
            unmatched_computers,
            unmatched_endpoints,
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

fn judge_endpoints(judged: &Judged<'_>) -> Option<ContractOutcome> {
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
    let matched = match (&computer.matched_endpoint_id, computer.matched_by) {
        (Some(ep_id), Some(MatchedBy::Serial)) => format!("Sophos endpoint {ep_id} (serial)"),
        (Some(ep_id), Some(MatchedBy::Hostname)) => format!("Sophos endpoint {ep_id} (hostname)"),
        _ => "no Sophos endpoint".to_owned(),
    };
    Observation {
        key: format!("computer-{}", computer.device_id),
        label: format!("Computer {label_id}"),
        detail: format!(
            "Platform {:?}; serial {}; hostname {}; matched {matched}; health {}; last seen {}. {}",
            computer.platform,
            computer.serial_number.as_deref().unwrap_or("none"),
            computer.hostname.as_deref().unwrap_or("none"),
            computer.health_overall.as_deref().unwrap_or("unknown"),
            format_when(computer.last_seen_at, "never"),
            computer.reason,
        ),
        source: format!("{SOURCE}, roster device {}", computer.device_id),
        observed_at,
    }
}

fn endpoints_error_detail(error: SourceError) -> &'static str {
    match error {
        SourceError::Authentication => {
            "Sophos Central refused the client credentials or bearer token, so endpoints could not be read."
        }
        SourceError::RoleDenied => {
            "Sophos Central refused GET /endpoint/v1/endpoints or /whoami/v1: assign the Service Principal Read-Only role under Global Settings > Access Control."
        }
        SourceError::RateLimited => {
            "Sophos Central returned HTTP 429 beyond the retry budget, so endpoints could not be read in full."
        }
        SourceError::PaginationGap => {
            "The Sophos Central endpoint listing stopped before its final page or returned an inconsistent cursor/total, so coverage is incomplete."
        }
        SourceError::Unavailable => {
            "Sophos Central could not be reached, so endpoints could not be read."
        }
        SourceError::InvalidResponse => {
            "Sophos Central returned an unreadable or untrusted endpoint or whoami response."
        }
        SourceError::ResponseTooLarge => {
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
        }
    }
}

/// Builds the portable [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on ALL runs and binary-searching listed computer observations to guarantee
/// the export stays within `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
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

    let summary_detail = if let Some(error) = inputs.endpoints_error {
        endpoints_error_detail(error).to_owned()
    } else if inputs.roster.is_none() {
        "No device connector has recorded a device roster for this workspace yet, so managed computers cannot be judged."
            .to_owned()
    } else if !assessment.roster_complete {
        if let Some(recorded) = inputs.roster.as_ref() {
            format!(
                "{}, so managed computers cannot be judged.",
                recorded.shortfall()
            )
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
            "{} of {} managed computers in scope have a healthy reporting Sophos Central sensor; {} unhealthy, {} stale, {} unmatched, {} undecided, {} excluded ({} unmatched Sophos endpoints).",
            assessment.covered,
            assessment.in_scope,
            assessment.unhealthy,
            assessment.stale,
            assessment.unmatched,
            assessment.undecided,
            assessment.excluded,
            assessment.unmatched_endpoints.len(),
        )
    };

    let mut facts = vec![Observation {
        key: "computers".to_owned(),
        label: "Managed computers".to_owned(),
        detail: summary_detail,
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    if inputs.endpoints_error == Some(SourceError::RoleDenied) {
        facts.push(Observation {
            key: "role-service-principal-read-only".to_owned(),
            label: "Role not granted".to_owned(),
            detail: format!(
                "Sophos Central refused the endpoint listing that requires {SERVICE_PRINCIPAL_READ_ONLY_ROLE}."
            ),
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

    if !assessment.unmatched_endpoints.is_empty() {
        let count = assessment.unmatched_endpoints.len();
        facts.push(Observation {
            key: "unmatched-sophos-endpoints".to_owned(),
            label: "Unmatched Sophos Central endpoints".to_owned(),
            detail: format!(
                "{count} Sophos Central endpoint(s) did not match an in-scope managed computer on the device roster."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let mut listed: Vec<&ComputerResult> = assessment
        .computers
        .iter()
        .filter(|computer| computer.standing != Standing::OutOfScope)
        .collect();
    listed.sort_by_key(|computer| match computer.standing {
        Standing::Unmatched | Standing::Unhealthy | Standing::Stale => 0,
        Standing::Covered => 2,
        Standing::Excluded => 3,
        _ => 1,
    });

    let description = if inputs.endpoints_error.is_some() || !assessment.roster_complete {
        "Sophos Central sensor coverage could not be judged because the endpoint listing or device roster was incomplete."
            .to_owned()
    } else {
        format!(
            "Sophos Central sensor coverage of the {} managed computers in scope.",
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
                    id: TARGET_ID.to_owned(),
                    name: TARGET_NAME.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["device_roster".to_owned(), "endpoints".to_owned()],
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
        assessment.undecided == 0 && assessment.missing_parameters.is_empty(),
        assessment.computers.iter().filter_map(|computer| {
            let resource = match computer.standing {
                Standing::Unhealthy | Standing::Stale => (
                    "endpoint",
                    computer.matched_endpoint_id.as_deref().unwrap_or_default(),
                ),
                Standing::Unmatched => rule_support::roster_device(inputs, &computer.device_id),
                _ => return None,
            };
            let name = computer
                .hostname
                .as_deref()
                .or(computer.serial_number.as_deref());
            Some((resource, name))
        }),
    )
}

/// Stored record of one run: rule version, full inputs (including the roster snapshot), parameters
/// used, and full assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SophosCentralReceipt)]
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

    /// Recomputes the sensor-coverage assessment offline from the stored inputs under `settings`
    /// without network or database calls.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays sensor coverage using the parameters recorded on the receipt, returning `None` if
    /// `rule_version` is not recognized by this release.
    pub fn replay_recorded(&self) -> Option<Outcome> {
        (self.rule_version == RULE_VERSION)
            .then(|| assess_parameters(&self.inputs, &self.parameters).outcome)
    }
}
