//! Kandji (Iru Endpoint Management) FileVault disk encryption check
//! (`kandji.filevault-enabled@1`) and shared `device_rosters` producer, implemented as pure
//! functions of what one run observed.
//!
//! A stored receipt holds every observed device and FileVault status record (never API tokens or
//! FileVault recovery keys) and replays offline to the exact same outcome. Recorded checks carry
//! compact judged inputs so portable connector-check exports replay offline and reject tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::device_roster;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        checked_count, format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// Required Kandji (Iru) read-only token permission label for `GET /api/v1/prism/device_information`.
pub(crate) const DEVICE_INFO_PERMISSION: &str = "Device information";

/// Required Kandji (Iru) read-only token permission label for `GET /api/v1/prism/filevault`.
pub(crate) const FILEVAULT_PERMISSION: &str = "FileVault";

/// Every read-only Kandji (Iru) permission requested by `kandji.filevault-enabled`.
pub const PERMISSIONS: [&str; 2] = [DEVICE_INFO_PERMISSION, FILEVAULT_PERMISSION];

pub const FILEVAULT_RULE_VERSION: &str = "kandji.filevault-enabled@1";

pub const FILEVAULT_RULE: RuleIdentity = RuleIdentity {
    id: "kandji.filevault-enabled",
    version: FILEVAULT_RULE_VERSION,
    provider: Provider::Kandji,
    permissions: &PERMISSIONS,
    check_prefix: "kandji-filevault",
    record_addressed: true,
    title: "FileVault disk encryption enabled on managed Macs",
    statement: "Every managed Mac in Kandji (Iru) outside the operator's excluded blueprints must report FileVault enabled with its recovery key escrowed (where reported), a non-empty serial number, and a check-in no older than the operator's window, with no unmanaged or orphaned FileVault device absent from the managed roster.",
};

pub const RULES: [RuleIdentity; 1] = [FILEVAULT_RULE];

pub const FILEVAULT_CATALOG: CatalogRule = CatalogRule {
    rule: FILEVAULT_RULE,
    resource_scope: "Managed Macs (`mdm_enabled = true`, `device__family = Mac`) of one Kandji (Iru) tenant, excluding members of the operator's excluded blueprints.",
    how_to_fix: "Enable FileVault disk encryption with recovery key escrow through a Kandji (Iru) FileVault Library Item on every managed Mac and reconcile any device missing from the managed roster or reporting a missing serial number. Where a device's last contact is dated in the future, check the clock of the server that runs Open Compliance first, then the device's own clock, and let the device report again. When evidence is insufficient, grant the API token read-only Device information and FileVault Prism permissions (never FileVault recovery key access), set the Check-in age window in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: FILEVAULT_RULE_VERSION,
        checks: "Reads managed device inventory from GET /api/v1/prism/device_information and FileVault encryption and escrow status from GET /api/v1/prism/filevault. Never calls recovery-key, bypass-code, or recovery-password endpoints.",
        passes_when: "At least one managed Mac is in scope, both Prism listings completed without pagination or permission gaps, every in-scope Mac has a non-empty serial number and a check-in within the operator's window, every in-scope Mac reports FileVault status = true without key_escrowed = false, and no FileVault device is missing from the managed device roster.",
        fails_when: "Any in-scope managed Mac with a recent check-in reports FileVault status = false, reports key_escrowed = false, or has no FileVault status report when the FileVault listing completed, or any FileVault Mac record is absent from a complete device_information roster.",
        insufficient_when: "The API token file is unreadable, the token was refused (401), a read permission is missing (403), requests were rate-limited or a page failed, the check-in age window is unset, no managed Mac is in scope, a device omits mdm_enabled or device__family, or an in-scope Mac has a missing/stale check-in or one dated in the future, missing serial number, or unknown FileVault status.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 1] = [FILEVAULT_CATALOG];

pub(crate) const SOURCE: &str = "Kandji (Iru) Prism API";
pub(crate) const COLLECTOR_VERSION: &str = "kandji-collector@1";

/// Parameter name reported in API assessments when unset.
pub const CHECKIN_WINDOW_PARAMETER: &str = "maxDaysSinceLastCheckin";

const MAX_BLUEPRINT_ID_LENGTH: usize = 128;

fn valid_blueprint_id(name: &str) -> bool {
    (1..=MAX_BLUEPRINT_ID_LENGTH).contains(&name.len())
        && name.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Kandji (Iru) blueprints excluded from scope (for example lab or loaner Macs).
/// Starts unset; unset means no exclusions.
pub const EXCLUDED_BLUEPRINT_IDS: Parameter = Parameter {
    key: "excluded_blueprint_ids",
    label: "Excluded blueprints",
    description: "Kandji (Iru) blueprint IDs whose Macs are left out of scope, such as lab or loaner devices.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_blueprint_id,
    name_hint: "Kandji (Iru) blueprint ID (for example 8b5f8e10-1234-4abc-9def-0123456789ab)",
    ignore_case: true,
};

/// Maximum age of a Mac's last check-in before its FileVault state is treated as undecided.
/// Neither Kandji/Iru nor the connector research states a default window, so it starts unset.
pub const MAX_DAYS_SINCE_LAST_CHECKIN: Parameter = Parameter {
    key: "max_days_since_last_checkin",
    label: "Check-in age window",
    description: "The most whole days since a managed Mac's last Kandji (Iru) check-in before its FileVault state is treated as undecided.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const FILEVAULT_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: FILEVAULT_RULE.id,
    parameters: &[EXCLUDED_BLUEPRINT_IDS, MAX_DAYS_SINCE_LAST_CHECKIN],
};

pub const PARAMETERS: [RuleParameters; 1] = [FILEVAULT_PARAMETERS];

pub const FILEVAULT_JUDGE: Judge = Judge {
    rule_id: FILEVAULT_RULE.id,
    rule_version: FILEVAULT_RULE.version,
    judge: judge_filevault,
};

pub const JUDGES: [Judge; 1] = [FILEVAULT_JUDGE];

/// Why a Kandji (Iru) Prism listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KandjiSourceError)]
pub enum SourceError {
    /// The local API token file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. Kandji was not contacted.
    SecretUnreadable,
    /// Kandji (Iru) rejected the Bearer API token (HTTP 401). Distinct from a missing permission.
    Authentication,
    /// Kandji (Iru) returned HTTP 403 because the API token lacks a required read-only permission.
    PermissionDenied,
    /// Kandji (Iru) returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed, pagination stalled without new device IDs, or `total` was not reached.
    PaginationGap,
    /// Kandji (Iru) was unreachable, timed out, returned HTTP 404 (Prism / API access may not be
    /// enabled on the tenant), returned 5xx, or attempted a redirect.
    Unavailable,
    /// Kandji (Iru) returned malformed JSON, an unexpected field type, or a record missing
    /// `device_id`.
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

/// Normalized operator parameters for `kandji.filevault-enabled`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiFileVaultParameters)]
pub struct FileVaultParameters {
    pub excluded_blueprint_ids: Vec<String>,
    #[schema(required = true)]
    pub max_days_since_last_checkin: Option<u32>,
}

impl FileVaultParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let excluded_blueprint_ids = normalize_blueprint_ids(
            settings
                .names(EXCLUDED_BLUEPRINT_IDS.key)
                .unwrap_or_default(),
        );
        let max_days_since_last_checkin = settings
            .days(MAX_DAYS_SINCE_LAST_CHECKIN.key)
            .map(u32::from);
        Self {
            excluded_blueprint_ids,
            max_days_since_last_checkin,
        }
    }

    pub fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.max_days_since_last_checkin.is_none() {
            missing.push(CHECKIN_WINDOW_PARAMETER.to_owned());
        }
        missing
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.max_days_since_last_checkin.is_none() {
            missing.push(MAX_DAYS_SINCE_LAST_CHECKIN.key);
        }
        missing
    }

    pub fn decided(&self) -> bool {
        self.max_days_since_last_checkin.is_some()
    }
}

fn normalize_blueprint_ids(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .filter(|id| valid_blueprint_id(id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Platform classification of a Kandji `device__family` label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KandjiFamily {
    Mac,
    NonMacRecognized(device_roster::Platform),
    AppleAppliance,
    Unknown,
}

/// Classifies a Kandji `device__family` string into Mac (FileVault candidate), recognized non-Mac
/// OS (written to `device_rosters` with its mapped `Platform`, out of scope for FileVault), Apple
/// non-computer appliance (out of scope for FileVault and excluded from `device_rosters` so Apple
/// TVs do not pollute `Platform::Other`), or unknown.
pub(crate) fn classify_kandji_family(raw: Option<&str>) -> KandjiFamily {
    let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return KandjiFamily::Unknown;
    };
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "appletv" | "apple tv" | "tvos" | "visionos" | "watchos"
    ) || lower.starts_with("tvos ")
        || lower.starts_with("visionos ")
        || lower.starts_with("watchos ")
    {
        return KandjiFamily::AppleAppliance;
    }
    match device_roster::Platform::parse(trimmed) {
        device_roster::Platform::Macos => KandjiFamily::Mac,
        device_roster::Platform::Other => KandjiFamily::Unknown,
        platform => KandjiFamily::NonMacRecognized(platform),
    }
}

/// One device record captured from `GET /api/v1/prism/device_information`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiDeviceInfo)]
pub struct DeviceInfo {
    pub device_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub host_name: Option<String>,
    #[schema(required = true)]
    pub device_family: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub blueprint_id: Option<String>,
    #[schema(required = true)]
    pub blueprint_name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub mdm_enabled: Option<bool>,
    #[schema(required = true)]
    pub last_checkin: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_checkin_mdm: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_checkin_agent: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_collected_at: Option<DateTime<Utc>>,
}

/// One FileVault record captured from `GET /api/v1/prism/filevault`. Holds status and escrow
/// metadata only; never holds recovery keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiFileVaultRecord)]
pub struct FileVaultRecord {
    pub device_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub device_family: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub blueprint_id: Option<String>,
    #[schema(required = true)]
    pub blueprint_name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub status: Option<bool>,
    #[schema(required = true)]
    pub key_type: Option<String>,
    #[schema(required = true)]
    pub key_escrowed: Option<bool>,
    #[schema(required = true)]
    pub regeneration_needed: Option<bool>,
    #[schema(required = true)]
    pub last_checkin: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_collected_at: Option<DateTime<Utc>>,
}

/// Whether the macOS application firewall of one device is on, captured from
/// `GET /api/v1/prism/application_firewall`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiFirewallRecord)]
pub struct FirewallRecord {
    pub device_id: String,
    #[schema(required = true)]
    pub status: Option<bool>,
    #[schema(required = true)]
    pub last_collected_at: Option<DateTime<Utc>>,
}

/// Everything one Kandji (Iru) run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiInputs)]
pub struct Inputs {
    pub api_host: String,
    pub observed_at: DateTime<Utc>,
    pub parameters: FileVaultParameters,
    /// Kandji (Iru) permissions refused by HTTP 403 during this run.
    pub missing_permissions: Vec<String>,
    #[schema(required = true)]
    pub expected_total_devices: Option<usize>,
    pub devices: Vec<DeviceInfo>,
    #[schema(required = true)]
    pub device_information_error: Option<SourceError>,
    #[schema(required = true)]
    pub expected_total_filevault: Option<usize>,
    pub filevault: Vec<FileVaultRecord>,
    #[schema(required = true)]
    pub filevault_error: Option<SourceError>,
    /// What was read of the application firewall. No test judges it; the device register shows it.
    /// Empty when the token may not read it and in receipts recorded before it was read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KandjiOutcome)]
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

/// What `kandji.filevault-enabled` established for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KandjiFileVaultStanding)]
pub enum FileVaultStanding {
    /// In scope, recent check-in, non-empty serial, FileVault enabled without `key_escrowed = false`.
    Encrypted,
    /// In scope, recent check-in, FileVault reported `status = false`.
    NotEncrypted,
    /// In scope, recent check-in, FileVault reported `status = true` with `key_escrowed = false`.
    KeyNotEscrowed,
    /// In scope, recent check-in, absent from a complete `prism/filevault` listing.
    MissingEncryptionReport,
    /// Reported by `prism/filevault` but absent from a complete `prism/device_information` roster.
    MissingFromRoster,
    /// In scope, recent check-in, no encryption failure proven, serial number missing or blank.
    MissingSerial,
    /// In scope, check-in timestamp missing or older than `max_days_since_last_checkin`.
    CheckinStale,
    /// In scope, recent check-in, FileVault endpoint errored or reported `status = null`.
    StateUnknown,
    /// Managed flag present, `device__family` missing or unrecognized.
    PlatformUnknown,
    /// `mdm_enabled` omitted or null.
    ManagementUnknown,
    /// Required operator parameter `max_days_since_last_checkin` is unset.
    NotDecided,
    /// Unmanaged (`mdm_enabled = false`), non-Mac platform / Apple appliance, or excluded blueprint.
    OutOfScope,
}

impl FileVaultStanding {
    fn failed(self) -> bool {
        matches!(
            self,
            Self::NotEncrypted
                | Self::KeyNotEscrowed
                | Self::MissingEncryptionReport
                | Self::MissingFromRoster
        )
    }

    fn undecided(self) -> bool {
        matches!(
            self,
            Self::MissingSerial
                | Self::CheckinStale
                | Self::StateUnknown
                | Self::PlatformUnknown
                | Self::ManagementUnknown
                | Self::NotDecided
        )
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Encrypted => Some(Outcome::Passed),
            standing if standing.failed() => Some(Outcome::Failed),
            Self::OutOfScope => None,
            _ => Some(Outcome::InsufficientEvidence),
        }
    }
}

/// Per-device FileVault receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiFileVaultComputerResult)]
pub struct FileVaultComputerResult {
    pub device_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub device_family: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub blueprint_id: Option<String>,
    #[schema(required = true)]
    pub blueprint_name: Option<String>,
    #[schema(required = true)]
    pub filevault_enabled: Option<bool>,
    #[schema(required = true)]
    pub key_escrowed: Option<bool>,
    #[schema(required = true)]
    pub key_type: Option<String>,
    #[schema(required = true)]
    pub last_checkin: Option<DateTime<Utc>>,
    pub standing: FileVaultStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiFileVaultAssessment)]
pub struct FileVaultAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub encrypted: u32,
    pub not_encrypted: u32,
    pub key_not_escrowed: u32,
    pub missing_from_roster: u32,
    pub missing_encryption_report: u32,
    pub undecided: u32,
    pub computers: Vec<FileVaultComputerResult>,
}

fn latest_devices_by_id(devices: &[DeviceInfo]) -> BTreeMap<&str, &DeviceInfo> {
    let mut latest = BTreeMap::new();
    for device in devices {
        latest.insert(device.device_id.as_str(), device);
    }
    latest
}

fn latest_filevault_by_id(records: &[FileVaultRecord]) -> BTreeMap<&str, &FileVaultRecord> {
    let mut latest = BTreeMap::new();
    for record in records {
        latest.insert(record.device_id.as_str(), record);
    }
    latest
}

fn excluded_blueprint(blueprint_id: Option<&str>, excluded: &[String]) -> bool {
    blueprint_id.is_some_and(|raw| {
        let normalized = raw.trim().to_ascii_lowercase();
        valid_blueprint_id(&normalized)
            && excluded
                .iter()
                .any(|item| item.trim().eq_ignore_ascii_case(&normalized))
    })
}

fn effective_checkin(device: &DeviceInfo) -> Option<DateTime<Utc>> {
    device
        .last_checkin
        .or(device.last_checkin_mdm)
        .or(device.last_checkin_agent)
}

fn has_serial(serial_number: Option<&str>) -> bool {
    serial_number.is_some_and(|raw| !raw.trim().is_empty())
}

/// Evaluates one rostered Kandji device in exact total-order standing precedence.
fn kandji_filevault_standing(
    device: &DeviceInfo,
    fv: Option<&FileVaultRecord>,
    inputs: &Inputs,
    excluded_blueprint_ids: &[String],
) -> (FileVaultStanding, String) {
    let family = classify_kandji_family(device.device_family.as_deref());
    // 1. OutOfScope
    if device.mdm_enabled == Some(false) {
        return (
            FileVaultStanding::OutOfScope,
            "Out of scope: device does not have MDM enabled in Kandji (Iru).".to_owned(),
        );
    }
    if matches!(
        family,
        KandjiFamily::NonMacRecognized(_) | KandjiFamily::AppleAppliance
    ) {
        return (
            FileVaultStanding::OutOfScope,
            format!(
                "Out of scope: device family {} is not a Mac.",
                device.device_family.as_deref().unwrap_or("non-Mac")
            ),
        );
    }
    if excluded_blueprint(device.blueprint_id.as_deref(), excluded_blueprint_ids) {
        return (
            FileVaultStanding::OutOfScope,
            "Out of scope: device belongs to an excluded Kandji (Iru) blueprint.".to_owned(),
        );
    }
    // 2. ManagementUnknown
    if device.mdm_enabled.is_none() {
        return (
            FileVaultStanding::ManagementUnknown,
            "Undecided: Kandji (Iru) did not report whether MDM is enabled on this device."
                .to_owned(),
        );
    }
    // 3. PlatformUnknown
    if family == KandjiFamily::Unknown {
        return (
            FileVaultStanding::PlatformUnknown,
            "Undecided: Kandji (Iru) did not report a recognized device family.".to_owned(),
        );
    }
    // 4. NotDecided
    let Some(days) = inputs.parameters.max_days_since_last_checkin else {
        return (
            FileVaultStanding::NotDecided,
            format!("Undecided: operator parameter {CHECKIN_WINDOW_PARAMETER} is not set."),
        );
    };
    // 5. CheckinStale
    if effective_checkin(device)
        .is_some_and(|contact| device_roster::is_future_contact(contact, inputs.observed_at))
    {
        return (
            FileVaultStanding::CheckinStale,
            device_roster::FUTURE_CONTACT_REASON.to_owned(),
        );
    }
    let recent = effective_checkin(device)
        .is_some_and(|checkin| inputs.observed_at - checkin <= Duration::days(i64::from(days)));
    if !recent {
        return (
            FileVaultStanding::CheckinStale,
            "Undecided: device check-in is missing or older than the operator's window.".to_owned(),
        );
    }
    // 6. Confirmed encryption failures (evaluated BEFORE MissingSerial so a missing serial
    //    never hides a known non-encryption failure).
    if let Some(record) = fv {
        if record.status == Some(false) {
            return (
                FileVaultStanding::NotEncrypted,
                "FileVault disk encryption is disabled on this managed Mac.".to_owned(),
            );
        }
        if record.status == Some(true) && record.key_escrowed == Some(false) {
            return (
                FileVaultStanding::KeyNotEscrowed,
                "FileVault is enabled, but the recovery key is not escrowed to Kandji (Iru)."
                    .to_owned(),
            );
        }
    } else if inputs.filevault_error.is_none() {
        return (
            FileVaultStanding::MissingEncryptionReport,
            "Managed Mac is present in device_information but has no FileVault status report."
                .to_owned(),
        );
    }
    // 7. MissingSerial
    if !has_serial(device.serial_number.as_deref()) {
        return (
            FileVaultStanding::MissingSerial,
            "Undecided: device serial number is missing or blank.".to_owned(),
        );
    }
    // 8. StateUnknown
    if inputs.filevault_error.is_some() {
        return (
            FileVaultStanding::StateUnknown,
            "Undecided: Kandji (Iru) FileVault listing did not complete.".to_owned(),
        );
    }
    let Some(record) = fv else {
        return (
            FileVaultStanding::StateUnknown,
            "Undecided: FileVault status is unavailable.".to_owned(),
        );
    };
    if record.status != Some(true) {
        return (
            FileVaultStanding::StateUnknown,
            "Undecided: Kandji (Iru) did not report FileVault encryption status for this Mac."
                .to_owned(),
        );
    }
    // 9. Encrypted
    (
        FileVaultStanding::Encrypted,
        if record.key_escrowed == Some(true) {
            "FileVault disk encryption is enabled and the recovery key is escrowed.".to_owned()
        } else {
            "FileVault disk encryption is enabled.".to_owned()
        },
    )
}

fn unrostered_filevault_in_scope(record: &FileVaultRecord, excluded_blueprints: &[String]) -> bool {
    if excluded_blueprint(record.blueprint_id.as_deref(), excluded_blueprints) {
        return false;
    }
    if let Some(family) = record.device_family.as_deref()
        && matches!(
            classify_kandji_family(Some(family)),
            KandjiFamily::NonMacRecognized(_) | KandjiFamily::AppleAppliance
        )
    {
        return false;
    }
    true
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any = !inputs.devices.is_empty() || !inputs.filevault.is_empty();
    if !inputs.missing_permissions.is_empty() {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    if let Some(error) = inputs.device_information_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    if let Some(error) = inputs.filevault_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
    }
    coverage
}

pub(crate) fn source_error_reason(error: SourceError, missing_permissions: &[String]) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Kandji (Iru) API token file could not be read on the server, is not a regular file, exceeds 64 KiB, or holds no usable token."
                .to_owned()
        }
        SourceError::Authentication => {
            "Kandji (Iru) rejected the Bearer API token (HTTP 401).".to_owned()
        }
        SourceError::PermissionDenied => {
            if missing_permissions.is_empty() {
                format!(
                    "Kandji (Iru) denied access because the API token lacks required read-only permissions ({DEVICE_INFO_PERMISSION}, {FILEVAULT_PERMISSION})."
                )
            } else {
                format!(
                    "Kandji (Iru) denied access because the API token lacks the {} permission(s).",
                    missing_permissions.join(", ")
                )
            }
        }
        SourceError::RateLimited => {
            "Kandji (Iru) rate limited API requests before Prism collection completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "A Kandji (Iru) Prism listing stopped before all pages were read or total was reached."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Kandji (Iru) was unavailable while reading Prism endpoints (or Prism API access is not enabled on the tenant)."
                .to_owned()
        }
        SourceError::InvalidResponse => {
            "Kandji (Iru) returned a malformed or invalid Prism API response.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Kandji (Iru) returned a Prism API response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub(crate) fn primary_source_error(inputs: &Inputs) -> Option<SourceError> {
    let errors = [inputs.device_information_error, inputs.filevault_error];
    [
        SourceError::SecretUnreadable,
        SourceError::Authentication,
        SourceError::PermissionDenied,
        SourceError::RateLimited,
        SourceError::PaginationGap,
        SourceError::ResponseTooLarge,
        SourceError::InvalidResponse,
        SourceError::Unavailable,
    ]
    .into_iter()
    .find(|&candidate| errors.contains(&Some(candidate)))
}

pub fn assess_filevault(inputs: &Inputs) -> FileVaultAssessment {
    let mut coverage = coverage(inputs);
    let excluded_blueprint_ids =
        normalize_blueprint_ids(inputs.parameters.excluded_blueprint_ids.clone());
    let devices_by_id = latest_devices_by_id(&inputs.devices);
    let fv_by_id = latest_filevault_by_id(&inputs.filevault);

    let mut computers: Vec<FileVaultComputerResult> = devices_by_id
        .values()
        .map(|device| {
            let fv = fv_by_id.get(device.device_id.as_str()).copied();
            let (standing, reason) =
                kandji_filevault_standing(device, fv, inputs, &excluded_blueprint_ids);
            FileVaultComputerResult {
                device_id: device.device_id.clone(),
                serial_number: device.serial_number.clone(),
                name: device.name.clone().or_else(|| device.host_name.clone()),
                device_family: device.device_family.clone(),
                os_version: device.os_version.clone(),
                user_email: device
                    .user_email
                    .clone()
                    .or_else(|| fv.and_then(|record| record.user_email.clone())),
                blueprint_id: device
                    .blueprint_id
                    .clone()
                    .or_else(|| fv.and_then(|record| record.blueprint_id.clone())),
                blueprint_name: device
                    .blueprint_name
                    .clone()
                    .or_else(|| fv.and_then(|record| record.blueprint_name.clone())),
                filevault_enabled: fv.and_then(|record| record.status),
                key_escrowed: fv.and_then(|record| record.key_escrowed),
                key_type: fv.and_then(|record| record.key_type.clone()),
                last_checkin: effective_checkin(device),
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();

    // Window-independent roster mismatch: FileVault records absent from a complete
    // device_information roster fail when max_days_since_last_checkin is decided (or NotDecided
    // while unset, matching rule-level SettingNotSet precedence).
    if inputs.device_information_error.is_none() {
        for (id, record) in &fv_by_id {
            if devices_by_id.contains_key(id) {
                continue;
            }
            if !unrostered_filevault_in_scope(record, &excluded_blueprint_ids) {
                continue;
            }
            let (standing, reason) = if inputs.parameters.max_days_since_last_checkin.is_some() {
                (
                    FileVaultStanding::MissingFromRoster,
                    "Device reported by prism/filevault is absent from the managed device_information roster."
                        .to_owned(),
                )
            } else {
                (
                    FileVaultStanding::NotDecided,
                    format!("Undecided: operator parameter {CHECKIN_WINDOW_PARAMETER} is not set."),
                )
            };
            computers.push(FileVaultComputerResult {
                device_id: record.device_id.clone(),
                serial_number: record.serial_number.clone(),
                name: record.name.clone(),
                device_family: record.device_family.clone(),
                os_version: None,
                user_email: record.user_email.clone(),
                blueprint_id: record.blueprint_id.clone(),
                blueprint_name: record.blueprint_name.clone(),
                filevault_enabled: record.status,
                key_escrowed: record.key_escrowed,
                key_type: record.key_type.clone(),
                last_checkin: record.last_checkin,
                standing,
                outcome: standing.outcome(),
                reason,
            });
        }
    }

    computers
        .sort_by(|a, b| (&a.serial_number, &a.device_id).cmp(&(&b.serial_number, &b.device_id)));

    let counts = (|| {
        let encrypted = checked_count(&computers, |c| c.standing == FileVaultStanding::Encrypted)?;
        let not_encrypted = checked_count(&computers, |c| {
            c.standing == FileVaultStanding::NotEncrypted
        })?;
        let key_not_escrowed = checked_count(&computers, |c| {
            c.standing == FileVaultStanding::KeyNotEscrowed
        })?;
        let missing_from_roster = checked_count(&computers, |c| {
            c.standing == FileVaultStanding::MissingFromRoster
        })?;
        let missing_encryption_report = checked_count(&computers, |c| {
            c.standing == FileVaultStanding::MissingEncryptionReport
        })?;
        let undecided = checked_count(&computers, |c| c.standing.undecided())?;
        let failed = not_encrypted
            .checked_add(key_not_escrowed)?
            .checked_add(missing_from_roster)?
            .checked_add(missing_encryption_report)?;
        let in_scope = encrypted.checked_add(failed)?.checked_add(undecided)?;
        Some((
            in_scope,
            encrypted,
            not_encrypted,
            key_not_escrowed,
            missing_from_roster,
            missing_encryption_report,
            failed,
            undecided,
        ))
    })();

    let (
        in_scope,
        encrypted,
        not_encrypted,
        key_not_escrowed,
        missing_from_roster,
        missing_encryption_report,
        failed,
        undecided,
        overflow,
    ) = match counts {
        Some((
            in_scope,
            encrypted,
            not_encrypted,
            key_not_escrowed,
            missing_from_roster,
            missing_encryption_report,
            failed,
            undecided,
        )) => (
            in_scope,
            encrypted,
            not_encrypted,
            key_not_escrowed,
            missing_from_roster,
            missing_encryption_report,
            failed,
            undecided,
            false,
        ),
        None => (u32::MAX, 0, 0, 0, 0, 0, 0, u32::MAX, true),
    };

    let missing_parameters = inputs.parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Device counts exceeded supported bounds.".to_owned(),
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
    } else if failed > 0 {
        (
            Outcome::Failed,
            format!(
                "{failed} of {in_scope} managed Macs in scope failed FileVault verification ({not_encrypted} not encrypted, {key_not_escrowed} key not escrowed, {missing_encryption_report} missing encryption report, {missing_from_roster} missing from roster)."
            ),
        )
    } else if let Some(error) = primary_source_error(inputs) {
        (
            Outcome::InsufficientEvidence,
            source_error_reason(error, &inputs.missing_permissions),
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Kandji (Iru) Prism coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No managed Macs were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed Macs in scope are undecided (stale or future check-in, missing serial, or unknown state)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {encrypted} managed Macs in scope report FileVault enabled with recent check-ins and valid serial numbers."
            ),
        )
    };

    FileVaultAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        encrypted,
        not_encrypted,
        key_not_escrowed,
        missing_from_roster,
        missing_encryption_report,
        undecided,
        computers,
    }
}

/// Whether `Device information` was granted during the run.
pub(crate) fn device_info_permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.device_information_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.devices.is_empty()).then_some(true),
    }
}

/// Whether `FileVault` was granted during the run.
pub(crate) fn filevault_permission_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.filevault_error {
        None => Some(true),
        Some(SourceError::PermissionDenied) => Some(false),
        Some(_) => (!inputs.filevault.is_empty()).then_some(true),
    }
}

fn bool_label(value: Option<bool>, yes: &'static str, no: &'static str) -> &'static str {
    match value {
        Some(true) => yes,
        Some(false) => no,
        None => "unknown",
    }
}

fn filevault_observation(
    computer: &FileVaultComputerResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let detail = format!(
        "Name {}; serial {}; user {}; OS {}; FileVault {}; key escrowed {}; last check-in {}. {}",
        computer.name.as_deref().unwrap_or("unknown"),
        computer.serial_number.as_deref().unwrap_or("missing"),
        computer.user_email.as_deref().unwrap_or("unassigned"),
        computer.os_version.as_deref().unwrap_or("unknown"),
        bool_label(computer.filevault_enabled, "enabled", "disabled"),
        bool_label(computer.key_escrowed, "yes", "no"),
        format_when(computer.last_checkin, "never"),
        computer.reason,
    );
    Observation {
        key: format!("device-{}", computer.device_id),
        label: format!(
            "Mac {}",
            computer
                .serial_number
                .as_deref()
                .or(computer.name.as_deref())
                .unwrap_or(&computer.device_id)
        ),
        detail,
        source: format!("{SOURCE}, device {}", computer.device_id),
        observed_at,
    }
}

fn sorted_unique(values: &[String], check: impl Fn(&str) -> bool) -> bool {
    values.iter().all(|v| check(v)) && values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Compact summary of judged inputs for `kandji.filevault-enabled@1`, bounded independently of
/// fleet size so portable check exports fit within `portable::MAX_BYTES` while replaying
/// accurately against `excluded_blueprint_ids`, `max_days_since_last_checkin`, and `observed_at`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FileVaultJudged {
    excluded_blueprint_ids: Vec<String>,
    /// Window-independent failures (FileVault rows absent from completed device_information roster).
    missing_from_roster: u32,
    /// Rostered Macs with valid serial, check-in timestamp, status=true, key_escrowed!=false.
    encrypted: u32,
    oldest_encrypted_checkin_at: Option<DateTime<Utc>>,
    /// Rostered Macs with check-in timestamp that fail encryption/escrow/missing-report.
    failing_rostered: u32,
    newest_failing_checkin_at: Option<DateTime<Utc>>,
    /// Rostered Macs that are undecided regardless of check-in window (no check-in timestamp or one in the future,
    /// management/platform/state unknown, or missing serial on a non-failing Mac).
    undecided: u32,
}

impl FileVaultJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let excluded_blueprint_ids =
            normalize_blueprint_ids(inputs.parameters.excluded_blueprint_ids.clone());
        let devices_by_id = latest_devices_by_id(&inputs.devices);
        let fv_by_id = latest_filevault_by_id(&inputs.filevault);
        let mut judged = Self {
            excluded_blueprint_ids,
            ..Self::default()
        };

        for device in devices_by_id.values() {
            let family = classify_kandji_family(device.device_family.as_deref());
            if device.mdm_enabled == Some(false)
                || matches!(
                    family,
                    KandjiFamily::NonMacRecognized(_) | KandjiFamily::AppleAppliance
                )
                || excluded_blueprint(
                    device.blueprint_id.as_deref(),
                    &judged.excluded_blueprint_ids,
                )
            {
                continue;
            }
            if device.mdm_enabled.is_none() || family == KandjiFamily::Unknown {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            }
            let Some(checkin) = effective_checkin(device)
                .filter(|checkin| !device_roster::is_future_contact(*checkin, inputs.observed_at))
            else {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            };
            let fv = fv_by_id.get(device.device_id.as_str()).copied();
            let failing = match fv {
                Some(record) => {
                    record.status == Some(false)
                        || (record.status == Some(true) && record.key_escrowed == Some(false))
                }
                None => inputs.filevault_error.is_none(),
            };
            if failing {
                judged.failing_rostered = judged.failing_rostered.checked_add(1)?;
                judged.newest_failing_checkin_at = Some(
                    judged
                        .newest_failing_checkin_at
                        .map_or(checkin, |newest| newest.max(checkin)),
                );
                continue;
            }
            if !has_serial(device.serial_number.as_deref()) || inputs.filevault_error.is_some() {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            }
            if fv.is_some_and(|record| record.status == Some(true)) {
                judged.encrypted = judged.encrypted.checked_add(1)?;
                judged.oldest_encrypted_checkin_at = Some(
                    judged
                        .oldest_encrypted_checkin_at
                        .map_or(checkin, |oldest| oldest.min(checkin)),
                );
            } else {
                judged.undecided = judged.undecided.checked_add(1)?;
            }
        }

        if inputs.device_information_error.is_none() {
            for (id, record) in &fv_by_id {
                if devices_by_id.contains_key(id) {
                    continue;
                }
                if unrostered_filevault_in_scope(record, &judged.excluded_blueprint_ids) {
                    judged.missing_from_roster = judged.missing_from_roster.checked_add(1)?;
                }
            }
        }

        Some(judged)
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        if self.excluded_blueprint_ids != expected_excluded
            || !sorted_unique(&self.excluded_blueprint_ids, valid_blueprint_id)
            || (self.encrypted > 0) != self.oldest_encrypted_checkin_at.is_some()
            || (self.failing_rostered > 0) != self.newest_failing_checkin_at.is_some()
        {
            return false;
        }
        self.missing_from_roster
            .checked_add(self.encrypted)
            .and_then(|total| total.checked_add(self.failing_rostered))
            .and_then(|total| total.checked_add(self.undecided))
            .is_some()
    }

    fn outcome(
        &self,
        parameters: &FileVaultParameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let Some(days) = parameters.max_days_since_last_checkin else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let has_in_scope = self.missing_from_roster > 0
            || self.encrypted > 0
            || self.failing_rostered > 0
            || self.undecided > 0;
        let has_failed = self.missing_from_roster > 0
            || self
                .newest_failing_checkin_at
                .is_some_and(|newest| observed_at - newest <= window);
        let has_undecided = self.undecided > 0
            || self
                .newest_failing_checkin_at
                .is_some_and(|newest| observed_at - newest > window)
            || self
                .oldest_encrypted_checkin_at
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

fn judge_filevault(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(FILEVAULT_PARAMETERS.parameters) {
        return None;
    }
    let parameters = FileVaultParameters::from_settings(&judged.settings);
    let inputs = serde_json::from_value::<FileVaultJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_blueprint_ids))?;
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
    for permission in &inputs.missing_permissions {
        facts.push(Observation {
            key: format!(
                "permission-{}",
                permission.to_ascii_lowercase().replace(' ', "-")
            ),
            label: "Permission not granted".to_owned(),
            detail: format!(
                "Kandji (Iru) refused the Prism request that requires the {permission} read-only permission."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    let shared_pre_endpoint = matches!(
        (inputs.device_information_error, inputs.filevault_error),
        (
            Some(SourceError::SecretUnreadable),
            Some(SourceError::SecretUnreadable)
        ) | (
            Some(SourceError::Authentication),
            Some(SourceError::Authentication)
        )
    );
    if shared_pre_endpoint {
        let error = inputs.device_information_error.unwrap();
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: "Collection incomplete".to_owned(),
            detail: source_error_reason(error, &inputs.missing_permissions),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Kandji (Iru) server configuration".to_owned()
            } else {
                SOURCE.to_owned()
            },
            observed_at: finished_at,
        });
    } else {
        for (key, endpoint, maybe_error) in [
            (
                "collection-error-device-information",
                "GET /api/v1/prism/device_information",
                inputs.device_information_error,
            ),
            (
                "collection-error-filevault",
                "GET /api/v1/prism/filevault",
                inputs.filevault_error,
            ),
        ] {
            if let Some(error) = maybe_error
                && error != SourceError::PermissionDenied
            {
                facts.push(Observation {
                    key: key.to_owned(),
                    label: "Collection incomplete".to_owned(),
                    detail: format!(
                        "{endpoint}: {}",
                        source_error_reason(error, &inputs.missing_permissions)
                    ),
                    source: if error == SourceError::SecretUnreadable {
                        "Open Compliance Kandji (Iru) server configuration".to_owned()
                    } else {
                        format!("{SOURCE} ({endpoint})")
                    },
                    observed_at: finished_at,
                });
            }
        }
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `kandji.filevault-enabled`, trimming
/// per-device observations only when needed so portable exports stay within `portable::MAX_BYTES`.
pub fn filevault_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &FileVaultAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let failed = assessment
        .not_encrypted
        .saturating_add(assessment.key_not_escrowed)
        .saturating_add(assessment.missing_from_roster)
        .saturating_add(assessment.missing_encryption_report);
    let mut facts = vec![Observation {
        key: "devices".to_owned(),
        label: "Managed Macs in scope".to_owned(),
        detail: format!(
            "{} of {} managed Macs in scope have FileVault enabled; {} failed, {} undecided. {}",
            assessment.encrypted,
            assessment.in_scope,
            failed,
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
    let judged = FileVaultJudged::of(inputs)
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
    let mut listed: Vec<&FileVaultComputerResult> = assessment
        .computers
        .iter()
        .filter(|computer| computer.standing != FileVaultStanding::OutOfScope)
        .collect();
    listed.sort_by_key(|computer| {
        if computer.standing.failed() {
            0
        } else if computer.standing == FileVaultStanding::Encrypted {
            2
        } else {
            1
        }
    });
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|computer| filevault_observation(computer, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "devices-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more managed Macs in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: FILEVAULT_RULE,
                target: Target {
                    id: inputs.api_host.clone(),
                    name: format!("Kandji (Iru) {}", inputs.api_host),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "prism/device_information".to_owned(),
                        "prism/filevault".to_owned(),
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
            format!(
                "FileVault disk encryption of {} managed Macs in scope on Kandji (Iru) {}.",
                assessment.in_scope, inputs.api_host
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    let result = portable::fit_check(workspace, listed.len(), keeping);
    if assessment.coverage != CoverageState::Complete || assessment.undecided != 0 {
        return result;
    }

    // Both Prism listings identify devices, including a report absent from the roster
    // or a roster entry missing its report. Use all failures before observation trimming.
    let resources = listed
        .iter()
        .filter(|computer| computer.standing.failed())
        .map(|computer| {
            let id = &computer.device_id;
            (!id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
            .then(|| {
                FailingResource::named_or_id(
                    format!("device/{id}"),
                    computer
                        .name
                        .as_deref()
                        .or(computer.serial_number.as_deref()),
                    id,
                )
            })
        })
        .collect();
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

/// The stored receipt of one Kandji (Iru) run: all observed inputs (no tokens or recovery keys)
/// and the FileVault assessment. Replays offline to the exact same outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = KandjiReceipt)]
pub struct Receipt {
    pub filevault_rule_version: String,
    pub inputs: Inputs,
    pub filevault: FileVaultAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let filevault = assess_filevault(&inputs);
        Self {
            filevault_rule_version: FILEVAULT_RULE_VERSION.to_owned(),
            inputs,
            filevault,
        }
    }

    /// Replays the receipt offline: recomputes the FileVault outcome strictly from `self.inputs`.
    /// Returns `None` for any unrecognized rule version.
    pub fn replay(&self) -> Option<Outcome> {
        (self.filevault_rule_version == FILEVAULT_RULE_VERSION)
            .then(|| assess_filevault(&self.inputs).outcome)
    }

    pub fn overall_outcome(&self) -> Outcome {
        self.filevault.outcome
    }
}

/// The shared device roster one Kandji (Iru) run read from `GET /api/v1/prism/device_information`.
///
/// Complete only when `device_information` completed cleanly without permission errors and every
/// device reported `mdm_enabled`. Unmanaged devices (`mdm_enabled = false`) and Apple non-computer
/// appliances (Apple TV / tvOS / visionOS / watchOS) are excluded; blank serial numbers stay
/// `None`. An incomplete roster lists no devices.
pub fn device_roster(inputs: &Inputs) -> device_roster::Roster {
    let incomplete = || device_roster::Roster {
        as_of: inputs.observed_at,
        complete: false,
        devices: Vec::new(),
    };
    if inputs.device_information_error.is_some()
        || inputs
            .missing_permissions
            .iter()
            .any(|perm| perm == DEVICE_INFO_PERMISSION)
    {
        return incomplete();
    }
    let latest = latest_devices_by_id(&inputs.devices);
    if latest.values().any(|device| device.mdm_enabled.is_none()) {
        return incomplete();
    }
    let mut devices = Vec::new();
    for device in latest.into_values() {
        if device.mdm_enabled != Some(true) {
            continue;
        }
        let platform = match classify_kandji_family(device.device_family.as_deref()) {
            KandjiFamily::Mac => device_roster::Platform::Macos,
            KandjiFamily::NonMacRecognized(platform) => platform,
            KandjiFamily::AppleAppliance => continue,
            KandjiFamily::Unknown => device_roster::Platform::Other,
        };
        let serial_number = device
            .serial_number
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let hostname = device
            .host_name
            .as_deref()
            .or(device.name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        devices.push(device_roster::Device {
            id: device.device_id.clone(),
            serial_number,
            hostname,
            entra_device_id: None,
            platform,
            source_platform: device.device_family.clone(),
        });
    }
    device_roster::Roster {
        as_of: inputs.observed_at,
        complete: true,
        devices,
    }
}

/// What the Kandji (Iru) run read about each managed device of [`device_roster`]: its assigned
/// user, FileVault status, application firewall, OS version and last check-in. A device with no
/// FileVault record, or a FileVault listing that failed, reports no encryption. Prism does not state
/// whether the screen locks with a password, nor which antivirus runs.
pub fn device_postures(inputs: &Inputs) -> Vec<device_roster::DevicePosture> {
    let excluded_blueprint_ids =
        normalize_blueprint_ids(inputs.parameters.excluded_blueprint_ids.clone());
    let filevault = latest_filevault_by_id(&inputs.filevault);
    let within = |time| {
        device_roster::reported_within(
            time,
            inputs.observed_at,
            inputs.parameters.max_days_since_last_checkin,
        )
    };
    let before = |time| {
        device_roster::reported_before(
            time,
            inputs.observed_at,
            inputs.parameters.max_days_since_last_checkin,
        )
    };
    let stated_firewall: BTreeMap<&str, &FirewallRecord> = inputs
        .firewall
        .iter()
        .filter(|record| record.status.is_some())
        .map(|record| (record.device_id.as_str(), record))
        .collect();
    let firewall: BTreeMap<&str, Option<bool>> = inputs
        .firewall
        .iter()
        .filter(|record| within(record.last_collected_at))
        .map(|record| (record.device_id.as_str(), record.status))
        .collect();
    latest_devices_by_id(&inputs.devices)
        .into_values()
        .map(|device| device_roster::DevicePosture {
            device_id: device.device_id.clone(),
            user_email: device.user_email.clone(),
            disk_encrypted: match kandji_filevault_standing(
                device,
                filevault.get(device.device_id.as_str()).copied(),
                inputs,
                &excluded_blueprint_ids,
            )
            .0
            {
                FileVaultStanding::Encrypted => Some(true),
                FileVaultStanding::NotEncrypted => Some(false),
                _ => None,
            },
            firewall: firewall
                .get(device.device_id.as_str())
                .copied()
                .flatten()
                .filter(|_| within(effective_checkin(device))),
            reportable: match classify_kandji_family(device.device_family.as_deref()) {
                KandjiFamily::Mac => vec![device_roster::Setting::Firewall],
                _ => Vec::new(),
            },
            outdated: stated_firewall
                .get(device.device_id.as_str())
                .filter(|record| {
                    before(record.last_collected_at) || before(effective_checkin(device))
                })
                .map(|_| device_roster::Setting::Firewall)
                .into_iter()
                .collect(),
            needs_setup: stated_firewall
                .get(device.device_id.as_str())
                .filter(|_| inputs.parameters.max_days_since_last_checkin.is_none())
                .map(|_| device_roster::Setting::Firewall)
                .into_iter()
                .collect(),
            os_version: device.os_version.clone(),
            last_seen_at: device.last_checkin,
            ..Default::default()
        })
        .collect()
}
