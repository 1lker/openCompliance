//! Fleet disk encryption check (`fleet.disk-encryption-enabled@1`) and shared `device_rosters`
//! producer, implemented as pure functions of what one run observed.
//!
//! A stored receipt holds every observed host (never API tokens or recovery keys) and replays
//! offline to the exact same outcome. Recorded checks carry compact judged inputs so portable
//! connector-check exports replay offline and reject tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::device_roster::{self, Platform};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// The Fleet role the API-only user needs to list hosts (`GET /api/v1/fleet/hosts`).
pub(crate) const HOSTS_PERMISSION: &str = "Observer";

/// Every read-only Fleet permission requested by `fleet.disk-encryption-enabled`.
pub const PERMISSIONS: [&str; 1] = [HOSTS_PERMISSION];

pub const ENCRYPTION_RULE_VERSION: &str = "fleet.disk-encryption-enabled@1";

pub const ENCRYPTION_RULE: RuleIdentity = RuleIdentity {
    id: "fleet.disk-encryption-enabled",
    version: ENCRYPTION_RULE_VERSION,
    provider: Provider::Fleet,
    permissions: &PERMISSIONS,
    check_prefix: "fleet-disk-encryption",
    record_addressed: true,
    title: "Disk encryption enabled on computers in Fleet",
    statement: "Every Mac, Windows, and Linux computer that Fleet manages (in the configured team, outside the operator's excluded platforms) must report disk encryption enabled, and must have been seen by Fleet within the operator's window.",
};

pub const RULES: [RuleIdentity; 1] = [ENCRYPTION_RULE];

pub const ENCRYPTION_CATALOG: CatalogRule = CatalogRule {
    rule: ENCRYPTION_RULE,
    resource_scope: "Mac, Windows, and Linux hosts of one Fleet server (or one Fleet team when a team is set), excluding the operator's excluded platforms. When a computer is enrolled twice, only its most recently seen host record counts.",
    how_to_fix: "Turn on disk encryption for every computer the check lists: FileVault on Macs, BitLocker on Windows, LUKS on Linux. Fleet can enforce FileVault and BitLocker through its disk encryption setting. Where a device's last contact is dated in the future, check the clocks of the Fleet server and of the server that runs Open Compliance, and let the device report again. When evidence is insufficient, give the API-only user the Observer role, set the Last seen window in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: ENCRYPTION_RULE_VERSION,
        checks: "Reads every host from GET /api/v1/fleet/hosts, page by page, and the disk_encryption_enabled value Fleet reports for each computer. Never calls disk encryption key, recovery lock, or other secret endpoints.",
        passes_when: "At least one computer is in scope, the host listing completed, and every computer in scope was seen within the operator's window and reports disk encryption enabled.",
        fails_when: "Any computer in scope that was seen within the operator's window reports disk encryption disabled.",
        insufficient_when: "The API token file is unreadable, the token was refused (401), the user lacks the Observer role (403), requests were rate limited or a page failed, the Last seen window is unset, no computer is in scope, or a computer in scope has an unknown platform, was not seen within the window, has a last-seen time in the future, or does not report its disk encryption.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [ENCRYPTION_CATALOG];

pub(crate) const SOURCE: &str = "Fleet REST API";
pub(crate) const COLLECTOR_VERSION: &str = "fleet-collector@1";

/// Parameter name reported in API assessments when unset.
pub const LAST_SEEN_WINDOW_PARAMETER: &str = "maxDaysSinceLastSeen";

const PLATFORM_NAMES: [&str; 3] = ["macos", "windows", "linux"];

fn valid_platform_name(name: &str) -> bool {
    PLATFORM_NAMES
        .iter()
        .any(|platform| platform.eq_ignore_ascii_case(name.trim()))
}

/// Platforms left out of scope (for example Linux servers whose disks a cloud provider
/// encrypts). Starts unset; unset means no exclusions.
pub const EXCLUDED_PLATFORMS: Parameter = Parameter {
    key: "excluded_platforms",
    label: "Excluded platforms",
    description: "Platforms whose computers are left out of scope: macos, windows, or linux.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_platform_name,
    name_hint: "macos, windows, or linux",
    ignore_case: true,
};

/// Most days since Fleet last saw a computer before its disk encryption state is treated as
/// undecided. Fleet states no default window, so it starts unset.
pub const MAX_DAYS_SINCE_LAST_SEEN: Parameter = Parameter {
    key: "max_days_since_last_seen",
    label: "Last seen window",
    description: "The most whole days since Fleet last saw a computer before its disk encryption state is treated as undecided.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const ENCRYPTION_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ENCRYPTION_RULE.id,
    parameters: &[EXCLUDED_PLATFORMS, MAX_DAYS_SINCE_LAST_SEEN],
};

pub const PARAMETERS: [RuleParameters; 1] = [ENCRYPTION_PARAMETERS];

pub const ENCRYPTION_JUDGE: Judge = Judge {
    rule_id: ENCRYPTION_RULE.id,
    rule_version: ENCRYPTION_RULE.version,
    judge: judge_encryption,
};

pub const JUDGES: [Judge; 1] = [ENCRYPTION_JUDGE];

/// Why the Fleet host listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FleetSourceError)]
pub enum SourceError {
    /// The local API token file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. Fleet was not contacted.
    SecretUnreadable,
    /// Fleet rejected the Bearer API token (HTTP 401). Distinct from a missing role.
    Authentication,
    /// Fleet returned HTTP 403 because the API-only user lacks a role that can list hosts.
    PermissionDenied,
    /// Fleet returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new host IDs.
    PaginationGap,
    /// Fleet was unreachable, timed out, returned HTTP 404 or 5xx, or attempted a redirect.
    Unavailable,
    /// Fleet returned malformed JSON, an unexpected field type, or a host without `id`.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Normalized operator parameters for `fleet.disk-encryption-enabled`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FleetEncryptionParameters)]
pub struct EncryptionParameters {
    pub excluded_platforms: Vec<String>,
    #[schema(required = true)]
    pub max_days_since_last_seen: Option<u32>,
}

impl EncryptionParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            excluded_platforms: normalize_platforms(
                settings.names(EXCLUDED_PLATFORMS.key).unwrap_or_default(),
            ),
            max_days_since_last_seen: settings.days(MAX_DAYS_SINCE_LAST_SEEN.key).map(u32::from),
        }
    }

    pub fn missing(&self) -> Vec<String> {
        if self.max_days_since_last_seen.is_none() {
            vec![LAST_SEEN_WINDOW_PARAMETER.to_owned()]
        } else {
            Vec::new()
        }
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        if self.max_days_since_last_seen.is_none() {
            vec![MAX_DAYS_SINCE_LAST_SEEN.key]
        } else {
            Vec::new()
        }
    }

    pub fn decided(&self) -> bool {
        self.max_days_since_last_seen.is_some()
    }
}

fn normalize_platforms(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| valid_platform_name(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Maps a Fleet `platform` value (`darwin`, `windows`, `ubuntu`, `rhel`, `chrome`, `ios`, ...)
/// to the shared roster platform.
pub(crate) fn fleet_platform(raw: Option<&str>) -> Platform {
    let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Platform::Other;
    };
    let lower = value.to_ascii_lowercase();
    match lower.as_str() {
        "darwin" => Platform::Macos,
        "windows" => Platform::Windows,
        "chrome" => Platform::Chromeos,
        "ios" => Platform::Ios,
        "ipados" => Platform::Ipados,
        "android" => Platform::Android,
        "linux" | "ubuntu" | "rhel" | "centos" | "debian" | "fedora" | "amzn" | "arch"
        | "manjaro" | "gentoo" | "kali" | "linuxmint" | "pop" | "nixos" | "sles" | "suse"
        | "rocky" | "almalinux" | "ol" | "endeavouros" | "tuxedo" | "neon" => Platform::Linux,
        _ if lower.starts_with("opensuse") => Platform::Linux,
        _ => Platform::parse(value),
    }
}

/// The platform name operators use in `excluded_platforms`, for computers only.
fn computer_platform_name(platform: Platform) -> Option<&'static str> {
    match platform {
        Platform::Macos => Some("macos"),
        Platform::Windows => Some("windows"),
        Platform::Linux => Some("linux"),
        _ => None,
    }
}

const PLACEHOLDER_SERIALS: [&str; 8] = [
    "0",
    "none",
    "default string",
    "system serial number",
    "to be filled by o.e.m.",
    "not specified",
    "not applicable",
    "unknown",
];

/// A hardware serial number that identifies one machine, or `None` for blanks and
/// firmware placeholders shared by many machines.
pub(crate) fn real_serial(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|value| !value.is_empty())?;
    let lower = trimmed.to_ascii_lowercase();
    (!PLACEHOLDER_SERIALS.contains(&lower.as_str())).then(|| trimmed.to_ascii_uppercase())
}

/// One host captured from `GET /api/v1/fleet/hosts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FleetHost)]
pub struct Host {
    pub id: u64,
    #[schema(required = true)]
    pub hardware_serial: Option<String>,
    /// Fleet's display name, else computer name, else hostname.
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    #[schema(required = true)]
    pub platform: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub team_id: Option<u64>,
    #[schema(required = true)]
    pub team_name: Option<String>,
    #[schema(required = true)]
    pub seen_time: Option<DateTime<Utc>>,
    /// Null when Fleet did not report disk encryption for the host.
    #[schema(required = true)]
    pub disk_encryption_enabled: Option<bool>,
}

/// Everything one Fleet run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FleetInputs)]
pub struct Inputs {
    pub api_host: String,
    /// The Fleet team the connection reads; null reads every host.
    #[schema(required = true)]
    pub team_id: Option<u64>,
    pub observed_at: DateTime<Utc>,
    pub parameters: EncryptionParameters,
    pub hosts: Vec<Host>,
    #[schema(required = true)]
    pub hosts_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FleetOutcome)]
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

/// What `fleet.disk-encryption-enabled` established for one host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FleetEncryptionStanding)]
pub enum EncryptionStanding {
    /// In scope, seen within the window, disk encryption enabled.
    Encrypted,
    /// In scope, seen within the window, disk encryption disabled.
    NotEncrypted,
    /// In scope, seen within the window, Fleet reports no disk encryption state.
    NotReported,
    /// In scope, never seen, last seen before the window, or a last-seen time in the future.
    Stale,
    /// Fleet reported no platform, or one this check does not recognize.
    PlatformUnknown,
    /// Required operator parameter `max_days_since_last_seen` is unset.
    NotDecided,
    /// A more recently seen host record with the same serial number exists.
    Superseded,
    /// Another team, a phone, tablet, or Chromebook, or an excluded platform.
    OutOfScope,
}

impl EncryptionStanding {
    fn failed(self) -> bool {
        self == Self::NotEncrypted
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::NotReported | Self::Stale | Self::PlatformUnknown | Self::NotDecided
        )
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Encrypted => Some(Outcome::Passed),
            Self::NotEncrypted => Some(Outcome::Failed),
            Self::Superseded | Self::OutOfScope => None,
            _ => Some(Outcome::InsufficientEvidence),
        }
    }
}

/// Per-host receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FleetHostResult)]
pub struct HostResult {
    pub host_id: u64,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub platform: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub team_name: Option<String>,
    #[schema(required = true)]
    pub disk_encryption_enabled: Option<bool>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
    pub standing: EncryptionStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FleetEncryptionAssessment)]
pub struct EncryptionAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub encrypted: u32,
    pub not_encrypted: u32,
    pub undecided: u32,
    pub hosts: Vec<HostResult>,
}

/// The latest record of each host ID, in ID order.
fn latest_hosts_by_id(hosts: &[Host]) -> BTreeMap<u64, &Host> {
    let mut latest = BTreeMap::new();
    for host in hosts {
        latest.insert(host.id, host);
    }
    latest
}

fn in_team(host: &Host, team_id: Option<u64>) -> bool {
    team_id.is_none_or(|team| host.team_id == Some(team))
}

/// Host IDs that a more recently seen record of the same machine replaces. Records are matched by
/// real serial number within the team; the most recently seen wins, then the higher ID.
fn superseded_ids(hosts: &BTreeMap<u64, &Host>, team_id: Option<u64>) -> BTreeSet<u64> {
    let mut newest: BTreeMap<String, &Host> = BTreeMap::new();
    let mut superseded = BTreeSet::new();
    for host in hosts.values() {
        if !in_team(host, team_id) {
            continue;
        }
        let Some(serial) = real_serial(host.hardware_serial.as_deref()) else {
            continue;
        };
        match newest.get(&serial) {
            Some(kept) if (kept.seen_time, kept.id) > (host.seen_time, host.id) => {
                superseded.insert(host.id);
            }
            Some(kept) => {
                superseded.insert(kept.id);
                newest.insert(serial, host);
            }
            None => {
                newest.insert(serial, host);
            }
        }
    }
    superseded
}

/// Scope of one host before the window applies: `Err` holds its out-of-scope or undecided
/// standing and reason.
fn scope(
    host: &Host,
    inputs: &Inputs,
    superseded: &BTreeSet<u64>,
    excluded_platforms: &[String],
) -> Result<(), (EncryptionStanding, String)> {
    if !in_team(host, inputs.team_id) {
        return Err((
            EncryptionStanding::OutOfScope,
            "Out of scope: host belongs to another Fleet team.".to_owned(),
        ));
    }
    if superseded.contains(&host.id) {
        return Err((
            EncryptionStanding::Superseded,
            "Out of scope: a more recently seen Fleet host record has the same serial number."
                .to_owned(),
        ));
    }
    let platform = fleet_platform(host.platform.as_deref());
    match computer_platform_name(platform) {
        Some(name) if excluded_platforms.iter().any(|excluded| excluded == name) => Err((
            EncryptionStanding::OutOfScope,
            format!("Out of scope: the {name} platform is excluded in this test's settings."),
        )),
        Some(_) => Ok(()),
        None if platform == Platform::Other => Err((
            EncryptionStanding::PlatformUnknown,
            "Undecided: Fleet did not report a recognized platform for this host.".to_owned(),
        )),
        None => Err((
            EncryptionStanding::OutOfScope,
            format!(
                "Out of scope: Fleet does not report disk encryption for {} devices.",
                host.platform.as_deref().unwrap_or("these")
            ),
        )),
    }
}

/// Evaluates one host in exact standing precedence.
fn standing(
    host: &Host,
    inputs: &Inputs,
    superseded: &BTreeSet<u64>,
    excluded_platforms: &[String],
) -> (EncryptionStanding, String) {
    if let Err(standing) = scope(host, inputs, superseded, excluded_platforms) {
        return standing;
    }
    let Some(days) = inputs.parameters.max_days_since_last_seen else {
        return (
            EncryptionStanding::NotDecided,
            format!("Undecided: operator parameter {LAST_SEEN_WINDOW_PARAMETER} is not set."),
        );
    };
    if host
        .seen_time
        .is_some_and(|contact| device_roster::is_future_contact(contact, inputs.observed_at))
    {
        return (
            EncryptionStanding::Stale,
            device_roster::FUTURE_CONTACT_REASON.to_owned(),
        );
    }
    let recent = host
        .seen_time
        .is_some_and(|seen| inputs.observed_at - seen <= Duration::days(i64::from(days)));
    if !recent {
        return (
            EncryptionStanding::Stale,
            "Undecided: Fleet has not seen this computer within the operator's window.".to_owned(),
        );
    }
    match host.disk_encryption_enabled {
        Some(true) => (
            EncryptionStanding::Encrypted,
            "Disk encryption is enabled.".to_owned(),
        ),
        Some(false) => (
            EncryptionStanding::NotEncrypted,
            "Disk encryption is disabled on this computer.".to_owned(),
        ),
        None => (
            EncryptionStanding::NotReported,
            "Undecided: Fleet did not report disk encryption for this computer.".to_owned(),
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.hosts_error {
        coverage = coverage.and(!inputs.hosts.is_empty(), coverage_reason(error));
    }
    coverage
}

fn checked_count<T>(items: &[T], predicate: impl Fn(&T) -> bool) -> Option<u32> {
    let mut count = 0u32;
    for item in items {
        if predicate(item) {
            count = count.checked_add(1)?;
        }
    }
    Some(count)
}

pub(crate) fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Fleet API token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => "Fleet rejected the Bearer API token (HTTP 401).".to_owned(),
        SourceError::PermissionDenied => format!(
            "Fleet denied the host listing because the API-only user lacks the {HOSTS_PERMISSION} role."
        ),
        SourceError::RateLimited => {
            "Fleet rate limited API requests before the host listing completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Fleet host listing stopped before all pages were read.".to_owned()
        }
        SourceError::Unavailable => {
            "Fleet was unavailable while listing hosts.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Fleet returned a malformed or invalid host listing.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Fleet returned a host listing, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    inputs.hosts_error
}

pub fn assess(inputs: &Inputs) -> EncryptionAssessment {
    let mut coverage = coverage(inputs);
    let excluded_platforms = normalize_platforms(inputs.parameters.excluded_platforms.clone());
    let hosts_by_id = latest_hosts_by_id(&inputs.hosts);
    let superseded = superseded_ids(&hosts_by_id, inputs.team_id);

    let mut hosts: Vec<HostResult> = hosts_by_id
        .values()
        .map(|host| {
            let (standing, reason) = standing(host, inputs, &superseded, &excluded_platforms);
            HostResult {
                host_id: host.id,
                serial_number: host.hardware_serial.clone(),
                name: host.name.clone().or_else(|| host.hostname.clone()),
                platform: host.platform.clone(),
                os_version: host.os_version.clone(),
                team_name: host.team_name.clone(),
                disk_encryption_enabled: host.disk_encryption_enabled,
                last_seen: host.seen_time,
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    hosts.sort_by(|a, b| (&a.serial_number, a.host_id).cmp(&(&b.serial_number, b.host_id)));

    let counts = (|| {
        let encrypted = checked_count(&hosts, |h| h.standing == EncryptionStanding::Encrypted)?;
        let not_encrypted = checked_count(&hosts, |h| h.standing.failed())?;
        let undecided = checked_count(&hosts, |h| h.standing.undecided())?;
        let in_scope = encrypted
            .checked_add(not_encrypted)?
            .checked_add(undecided)?;
        Some((in_scope, encrypted, not_encrypted, undecided))
    })();
    let overflow = counts.is_none();
    let (in_scope, encrypted, not_encrypted, undecided) =
        counts.unwrap_or((u32::MAX, 0, 0, u32::MAX));

    let missing_parameters = inputs.parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Host counts exceeded supported bounds.".to_owned(),
        )
    } else if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Required operator parameter not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else if not_encrypted > 0 {
        (
            Outcome::Failed,
            format!(
                "{not_encrypted} of {in_scope} computers in scope report disk encryption disabled."
            ),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Fleet host coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No Mac, Windows, or Linux computers were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} computers in scope are undecided (not seen within the window, a last-seen time in the future, no encryption report, or unknown platform)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {encrypted} computers in scope report disk encryption enabled and were seen within the window."
            ),
        )
    };

    EncryptionAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        encrypted,
        not_encrypted,
        undecided,
        hosts,
    }
}

/// Whether the Observer role was granted during the run.
pub(crate) fn hosts_permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.hosts_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.hosts.is_empty()).then_some(true),
    }
}

fn platform_label(platform: Option<&str>) -> &'static str {
    match fleet_platform(platform) {
        Platform::Macos => "Mac",
        Platform::Windows => "Windows PC",
        Platform::Linux => "Linux computer",
        _ => "Host",
    }
}

fn encryption_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "not reported",
    }
}

fn host_observation(host: &HostResult, observed_at: DateTime<Utc>) -> Observation {
    let detail = format!(
        "Name {}; serial {}; OS {}; team {}; disk encryption {}; last seen {}. {}",
        host.name.as_deref().unwrap_or("unknown"),
        host.serial_number.as_deref().unwrap_or("missing"),
        host.os_version.as_deref().unwrap_or("unknown"),
        host.team_name.as_deref().unwrap_or("none"),
        encryption_label(host.disk_encryption_enabled),
        format_when(host.last_seen, "never"),
        host.reason,
    );
    let id = host.host_id.to_string();
    Observation {
        key: format!("host-{id}"),
        label: format!(
            "{} {}",
            platform_label(host.platform.as_deref()),
            host.serial_number
                .as_deref()
                .or(host.name.as_deref())
                .unwrap_or(&id)
        ),
        detail,
        source: format!("{SOURCE}, host {id}"),
        observed_at,
    }
}

fn sorted_unique(values: &[String], check: impl Fn(&str) -> bool) -> bool {
    values.iter().all(|v| check(v)) && values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Compact summary of judged inputs for `fleet.disk-encryption-enabled@1`, bounded independently
/// of fleet size so portable check exports replay offline against `excluded_platforms`,
/// `max_days_since_last_seen`, and the run's finish time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptionJudged {
    excluded_platforms: Vec<String>,
    /// Computers in scope with a last-seen time that report encryption enabled.
    encrypted: u32,
    oldest_encrypted_seen_at: Option<DateTime<Utc>>,
    /// Computers in scope with a last-seen time that report encryption disabled.
    failing: u32,
    newest_failing_seen_at: Option<DateTime<Utc>>,
    /// Hosts that are undecided whatever the window: unknown platform, never seen, a
    /// last-seen time in the future, or no encryption report.
    undecided: u32,
}

impl EncryptionJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let excluded_platforms = normalize_platforms(inputs.parameters.excluded_platforms.clone());
        let hosts_by_id = latest_hosts_by_id(&inputs.hosts);
        let superseded = superseded_ids(&hosts_by_id, inputs.team_id);
        let mut judged = Self {
            excluded_platforms,
            ..Self::default()
        };
        for host in hosts_by_id.values() {
            match scope(host, inputs, &superseded, &judged.excluded_platforms) {
                Ok(()) => {}
                Err((EncryptionStanding::PlatformUnknown, _)) => {
                    judged.undecided = judged.undecided.checked_add(1)?;
                    continue;
                }
                Err(_) => continue,
            }
            let Some(seen) = host
                .seen_time
                .filter(|seen| !device_roster::is_future_contact(*seen, inputs.observed_at))
            else {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            };
            match host.disk_encryption_enabled {
                Some(true) => {
                    judged.encrypted = judged.encrypted.checked_add(1)?;
                    judged.oldest_encrypted_seen_at = Some(
                        judged
                            .oldest_encrypted_seen_at
                            .map_or(seen, |oldest| oldest.min(seen)),
                    );
                }
                Some(false) => {
                    judged.failing = judged.failing.checked_add(1)?;
                    judged.newest_failing_seen_at = Some(
                        judged
                            .newest_failing_seen_at
                            .map_or(seen, |newest| newest.max(seen)),
                    );
                }
                None => judged.undecided = judged.undecided.checked_add(1)?,
            }
        }
        Some(judged)
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        self.excluded_platforms == expected_excluded
            && sorted_unique(&self.excluded_platforms, valid_platform_name)
            && (self.encrypted > 0) == self.oldest_encrypted_seen_at.is_some()
            && (self.failing > 0) == self.newest_failing_seen_at.is_some()
            && self
                .encrypted
                .checked_add(self.failing)
                .and_then(|total| total.checked_add(self.undecided))
                .is_some()
    }

    fn outcome(
        &self,
        parameters: &EncryptionParameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let Some(days) = parameters.max_days_since_last_seen else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let has_in_scope = self.encrypted > 0 || self.failing > 0 || self.undecided > 0;
        let has_failed = self
            .newest_failing_seen_at
            .is_some_and(|newest| observed_at - newest <= window);
        let has_undecided = self.undecided > 0
            || self
                .newest_failing_seen_at
                .is_some_and(|newest| observed_at - newest > window)
            || self
                .oldest_encrypted_seen_at
                .is_some_and(|oldest| observed_at - oldest > window);
        Some(if has_failed {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_encryption(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(ENCRYPTION_PARAMETERS.parameters) {
        return None;
    }
    let parameters = EncryptionParameters::from_settings(&judged.settings);
    let inputs = serde_json::from_value::<EncryptionJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_platforms))?;
    inputs.outcome(&parameters, judged.finished_at)
}

fn error_observations(
    inputs: &Inputs,
    missing_parameters: &[String],
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let mut facts = Vec::new();
    for name in missing_parameters {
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
    if let Some(error) = inputs.hosts_error {
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: if error == SourceError::PermissionDenied {
                "Permission not granted".to_owned()
            } else {
                "Collection incomplete".to_owned()
            },
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Fleet server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /api/v1/fleet/hosts)")
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `fleet.disk-encryption-enabled`, trimming
/// per-host observations only when needed so portable exports stay within `portable::MAX_BYTES`.
pub fn encryption_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &EncryptionAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "hosts".to_owned(),
        label: "Computers in scope".to_owned(),
        detail: format!(
            "{} of {} computers in scope report disk encryption enabled; {} disabled, {} undecided. {}",
            assessment.encrypted,
            assessment.in_scope,
            assessment.not_encrypted,
            assessment.undecided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(error_observations(
        inputs,
        &assessment.missing_parameters,
        finished_at,
    ));
    let judged = EncryptionJudged::of(inputs)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
    let blocking_settings: Vec<&'static str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        inputs.parameters.missing_keys()
    } else {
        Vec::new()
    };
    let mut listed: Vec<&HostResult> = assessment
        .hosts
        .iter()
        .filter(|host| host.outcome.is_some())
        .collect();
    listed.sort_by_key(|host| {
        if host.standing.failed() {
            0
        } else if host.standing == EncryptionStanding::Encrypted {
            2
        } else {
            1
        }
    });
    let scope_label = match inputs.team_id {
        Some(team) => format!("hosts?team_id={team}"),
        None => "hosts".to_owned(),
    };
    let failing = (assessment.outcome == Outcome::Failed
        && assessment.coverage == CoverageState::Complete
        && assessment.undecided == 0
        && assessment.not_encrypted as usize <= FAILING_RESOURCES_MAX)
        .then(|| {
            assessment
                .hosts
                .iter()
                .filter(|host| host.standing == EncryptionStanding::NotEncrypted)
                .map(|host| {
                    let id = host.host_id;
                    (id != 0).then(|| {
                        FailingResource::named_or_id(
                            format!("host/{id}"),
                            host.name.as_deref().or(host.serial_number.as_deref()),
                            &format!("Host {id}"),
                        )
                    })
                })
                .collect::<Option<Vec<_>>>()
        })
        .flatten();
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
                    "{} more computers in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: ENCRYPTION_RULE,
                target: Target {
                    id: inputs.api_host.clone(),
                    name: format!("Fleet {}", inputs.api_host),
                },
                run: CollectionRun {
                    requested_scope: vec![scope_label.clone()],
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
            format!(
                "Disk encryption of {} computers in scope on Fleet {}.",
                assessment.in_scope, inputs.api_host
            ),
        )
        .with_failing_resources(failing.clone())
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    fit_check(workspace, listed.len(), keeping)
}

fn fit_check(workspace: &str, count: usize, keeping: impl Fn(usize) -> CheckResult) -> CheckResult {
    let whole = keeping(count);
    if count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, count);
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

/// The stored receipt of one Fleet run: all observed inputs (no tokens or keys) and the disk
/// encryption assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FleetReceipt)]
pub struct Receipt {
    pub rule_version: String,
    pub inputs: Inputs,
    pub assessment: EncryptionAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let assessment = assess(&inputs);
        Self {
            rule_version: ENCRYPTION_RULE_VERSION.to_owned(),
            inputs,
            assessment,
        }
    }

    /// Replays the receipt offline from `self.inputs`. Returns `None` for any unrecognized rule
    /// version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.rule_version == ENCRYPTION_RULE_VERSION).then(|| assess(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.assessment.outcome
    }
}

/// The shared device roster one Fleet run read from `GET /api/v1/fleet/hosts`.
///
/// Complete only when the host listing completed. Holds the hosts of the configured team, one
/// record per machine (superseded duplicates left out); placeholder serial numbers stay `None`.
/// An incomplete roster lists no devices.
pub fn device_roster(inputs: &Inputs) -> device_roster::Roster {
    if inputs.hosts_error.is_some() {
        return device_roster::Roster {
            as_of: inputs.observed_at,
            complete: false,
            devices: Vec::new(),
        };
    }
    let latest = latest_hosts_by_id(&inputs.hosts);
    let superseded = superseded_ids(&latest, inputs.team_id);
    let devices = latest
        .into_values()
        .filter(|host| in_team(host, inputs.team_id) && !superseded.contains(&host.id))
        .map(|host| device_roster::Device {
            id: host.id.to_string(),
            serial_number: real_serial(host.hardware_serial.as_deref()),
            hostname: host
                .hostname
                .as_deref()
                .or(host.name.as_deref())
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
            entra_device_id: None,
            platform: fleet_platform(host.platform.as_deref()),
            source_platform: host.platform.clone(),
        })
        .collect();
    device_roster::Roster {
        as_of: inputs.observed_at,
        complete: true,
        devices,
    }
}

/// What the Fleet run read about each host of [`device_roster`]: disk encryption, OS version and
/// when the host was last seen. Fleet's host listing names no assigned user.
pub fn device_postures(inputs: &Inputs) -> Vec<device_roster::DevicePosture> {
    let excluded_platforms = normalize_platforms(inputs.parameters.excluded_platforms.clone());
    let hosts_by_id = latest_hosts_by_id(&inputs.hosts);
    let superseded = superseded_ids(&hosts_by_id, inputs.team_id);
    hosts_by_id
        .values()
        .map(|host| device_roster::DevicePosture {
            device_id: host.id.to_string(),
            disk_encrypted: match standing(host, inputs, &superseded, &excluded_platforms).0 {
                EncryptionStanding::Encrypted => Some(true),
                EncryptionStanding::NotEncrypted => Some(false),
                _ => None,
            },
            os_version: host.os_version.clone(),
            last_seen_at: host.seen_time,
            ..Default::default()
        })
        .collect()
}
