//! Rule 3 (`IAN-221`): `microsoft-intune.defender-protection-state@2` (with `@1` replay retained).
//!
//! Checks that every managed Windows computer in scope in standalone Intune reports Microsoft
//! Defender protection enabled (`malwareProtectionEnabled`), real-time protection enabled
//! (`realTimeProtectionEnabled`), tamper protection enabled (`tamperProtectionEnabled`),
//! signatures up to date (`signatureUpdateOverdue == false`), a recognized
//! `windowsDefenderProductStatus` (`productStatus`) with no critical failure flags, and a fresh
//! `lastReportedDateTime` within the operator's window. `quickScanOverdue` is recorded for context
//! only.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    COLLECTOR_VERSION, EXCLUDED_DEVICE_IDS, INCLUDED_OWNER_TYPES,
    INCLUDED_OWNER_TYPES_RESEARCH_NAME, MAX_DAYS_SINCE_LAST_SYNC,
    MAX_DAYS_SINCE_LAST_SYNC_RESEARCH_NAME, Outcome, SOURCE, checked_increment, fit_check_result,
    is_within_window, missing_parameter_observation, normalized_ids,
    protection_state_error_observation, scoped_protection_state_errors, source_error_observation,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{Judge, Judged},
        rebuilt_coverage,
    },
    intune::{
        collect::{ManagedDevice, Snapshot, SourceError, WindowsProtectionState},
        constants::{
            GraphOs, MANAGED_DEVICES_READ, OwnerType, Platform, ProductStatusVerdict,
            assess_defender_product_status, classify_graph_os, is_config_manager_agent,
        },
    },
    test_settings::{RuleParameters, Settings},
};

pub const RULE_VERSION: &str = "microsoft-intune.defender-protection-state@2";
pub const RULE_V1_VERSION: &str = "microsoft-intune.defender-protection-state@1";

pub const DEFENDER_PROTECTION_STATE: RuleIdentity = RuleIdentity {
    id: "microsoft-intune.defender-protection-state",
    version: RULE_VERSION,
    provider: Provider::Intune,
    permissions: &[MANAGED_DEVICES_READ],
    check_prefix: "intune-defender-protection",
    record_addressed: true,
    title: "Microsoft Defender protection state on Intune Windows devices",
    statement: "Every managed Windows computer in scope in Microsoft Intune must report Microsoft Defender malware protection on, real-time protection on, tamper protection on, signatures current, a recognized windowsDefenderProductStatus with no critical failure flags, and a recent protection state report within the operator's window.",
};

pub const DEFENDER_PROTECTION_STATE_V1: RuleIdentity = RuleIdentity {
    id: "microsoft-intune.defender-protection-state",
    version: RULE_V1_VERSION,
    provider: Provider::Intune,
    permissions: &[MANAGED_DEVICES_READ],
    check_prefix: "intune-defender-protection",
    record_addressed: true,
    title: "Microsoft Defender protection state on Intune Windows devices",
    statement: "Every managed Windows computer in scope in Microsoft Intune must report Microsoft Defender malware protection on, real-time protection on, tamper protection on, signatures current, and a recent protection state report within the operator's window.",
};

pub const CATALOG_DEFENDER_PROTECTION_STATE: CatalogRule = CatalogRule {
    rule: DEFENDER_PROTECTION_STATE,
    resource_scope: "Managed Windows computers of one standalone Microsoft Intune tenant in the operator's owner types, minus excluded devices.",
    how_to_fix: "Turn Microsoft Defender Antivirus, real-time protection, and tamper protection on via Intune policy, resolve overdue security intelligence updates, and remediate any critical windowsDefenderProductStatus errors (such as serviceNotRunning, platformOutOfDate, productExpired, or threatRemediationFailedCritically). When evidence is insufficient, grant DeviceManagementManagedDevices.Read.All with admin consent and set Last-sync window and Owner types in scope in this test's Settings section (devices running a third-party anti-malware agent that replaces Defender stay undecided here).",
    versions: &[
        RuleVersion {
            version: RULE_VERSION,
            checks: "Lists managed devices and reads windowsProtectionState per managed Windows computer over Microsoft Graph v1.0, checking malwareProtectionEnabled, realTimeProtectionEnabled, tamperProtectionEnabled, signatureUpdateOverdue, productStatus (windowsDefenderProductStatus flag names and bitmasks), and lastReportedDateTime. quickScanOverdue is recorded for context only and does not affect pass/fail.",
            passes_when: "All required parameters are set, device and protection-state reads completed in full, at least one Windows computer is in scope, and every Windows computer in scope reports malwareProtectionEnabled = true, realTimeProtectionEnabled = true, tamperProtectionEnabled = true, signatureUpdateOverdue = false, a recognized productStatus with no critical failure flags (such as noStatus or noStatusFlagsSet), and lastReportedDateTime within the operator's last-sync window.",
            fails_when: "Any Windows computer in scope reports malwareProtectionEnabled = false, realTimeProtectionEnabled = false, tamperProtectionEnabled = false, signatureUpdateOverdue = true, or a critical windowsDefenderProductStatus flag (serviceNotRunning, serviceStartedWithoutMalwareProtection, avSignaturesOutOfDate, asSignaturesOutOfDate, productExpired, threatRemediationFailedCritically, platformOutOfDate, or signatureOrPlatformEndOfLifeIsPastOrIsImpending) within the operator's last-sync window.",
            insufficient_when: "maxDaysSinceLastSync or includedOwnerTypes is unset, DeviceManagementManagedDevices.Read.All is missing, credentials expired, Microsoft Graph returned HTTP 429 or a failed page, no Windows computers are in scope, or any Windows computer in scope has an empty windowsProtectionState, null protection flags, null/empty/unrecognized productStatus, stale/missing/invalid lastReportedDateTime, or unknown owner type/platform.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: RULE_V1_VERSION,
            checks: "Lists managed devices and reads windowsProtectionState per managed Windows computer over Microsoft Graph v1.0, checking malwareProtectionEnabled, realTimeProtectionEnabled, tamperProtectionEnabled, signatureUpdateOverdue, and lastReportedDateTime.",
            passes_when: "All required parameters are set, device and protection-state reads completed in full, at least one Windows computer is in scope, and every Windows computer in scope reports malwareProtectionEnabled = true, realTimeProtectionEnabled = true, tamperProtectionEnabled = true, signatureUpdateOverdue = false, and lastReportedDateTime within the operator's last-sync window.",
            fails_when: "Any Windows computer in scope reports malwareProtectionEnabled = false, realTimeProtectionEnabled = false, tamperProtectionEnabled = false, or signatureUpdateOverdue = true within the operator's last-sync window.",
            insufficient_when: "maxDaysSinceLastSync or includedOwnerTypes is unset, DeviceManagementManagedDevices.Read.All is missing, credentials expired, Microsoft Graph returned HTTP 429 or a failed page, no Windows computers are in scope, or any Windows computer in scope has an empty windowsProtectionState, null protection flags, stale/missing/invalid lastReportedDateTime, or unknown owner type/platform.",
            ..RuleVersion::BASE
        },
    ],
};

pub const DEFENDER_PROTECTION_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: DEFENDER_PROTECTION_STATE.id,
    parameters: &[
        MAX_DAYS_SINCE_LAST_SYNC,
        INCLUDED_OWNER_TYPES,
        EXCLUDED_DEVICE_IDS,
    ],
};

pub const JUDGE: Judge = Judge {
    rule_id: DEFENDER_PROTECTION_STATE.id,
    rule_version: DEFENDER_PROTECTION_STATE.version,
    judge: judge_defender_protection,
};

pub const JUDGE_V1: Judge = Judge {
    rule_id: DEFENDER_PROTECTION_STATE_V1.id,
    rule_version: DEFENDER_PROTECTION_STATE_V1.version,
    judge: judge_defender_protection,
};

/// Operator parameters resolved for `microsoft-intune.defender-protection-state`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDefenderProtectionParameters)]
pub struct DefenderProtectionParameters {
    #[schema(required = true)]
    pub max_days_since_last_sync: Option<u16>,
    #[schema(required = true)]
    pub included_owner_types: Option<Vec<OwnerType>>,
    pub excluded_device_ids: Vec<String>,
}

impl DefenderProtectionParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let max_days_since_last_sync = settings.days(MAX_DAYS_SINCE_LAST_SYNC.key);
        let included_owner_types = settings.names(INCLUDED_OWNER_TYPES.key).map(|names| {
            let mut list: Vec<OwnerType> = names
                .iter()
                .filter_map(|name| OwnerType::parse(name))
                .collect();
            list.sort_unstable();
            list.dedup();
            list
        });
        let excluded_device_ids = settings
            .names(EXCLUDED_DEVICE_IDS.key)
            .map(|names| normalized_ids(&names))
            .unwrap_or_default();
        Self {
            max_days_since_last_sync,
            included_owner_types,
            excluded_device_ids,
        }
    }

    pub fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.max_days_since_last_sync.is_none() {
            missing.push(MAX_DAYS_SINCE_LAST_SYNC_RESEARCH_NAME.to_owned());
        }
        if self
            .included_owner_types
            .as_deref()
            .is_none_or(|owners| owners.is_empty())
        {
            missing.push(INCLUDED_OWNER_TYPES_RESEARCH_NAME.to_owned());
        }
        missing
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.max_days_since_last_sync.is_none() {
            missing.push(MAX_DAYS_SINCE_LAST_SYNC.key);
        }
        if self
            .included_owner_types
            .as_deref()
            .is_none_or(|owners| owners.is_empty())
        {
            missing.push(INCLUDED_OWNER_TYPES.key);
        }
        missing
    }

    pub fn decided(&self) -> bool {
        self.max_days_since_last_sync.is_some()
            && self
                .included_owner_types
                .as_deref()
                .is_some_and(|owners| !owners.is_empty())
    }
}

/// Classification of one managed device for Defender protection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneDefenderStanding)]
pub enum DefenderStanding {
    Protected,
    ProtectionOff,
    ProtectionStateMissing,
    ProtectionFieldsUnknown,
    ReportStale,
    OwnerTypeUnknown,
    PlatformUnknown,
    NotDecided,
    OutOfScope,
}

impl DefenderStanding {
    pub fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Protected => Some(Outcome::Passed),
            Self::ProtectionOff => Some(Outcome::Failed),
            Self::ProtectionStateMissing
            | Self::ProtectionFieldsUnknown
            | Self::ReportStale
            | Self::OwnerTypeUnknown
            | Self::PlatformUnknown
            | Self::NotDecided => Some(Outcome::InsufficientEvidence),
            Self::OutOfScope => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDefenderDeviceResult)]
pub struct DefenderDeviceResult {
    pub id: String,
    #[schema(required = true)]
    pub device_name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub operating_system: Option<String>,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    #[schema(required = true)]
    pub malware_protection_enabled: Option<bool>,
    #[schema(required = true)]
    pub real_time_protection_enabled: Option<bool>,
    #[schema(required = true)]
    pub tamper_protection_enabled: Option<bool>,
    #[schema(required = true)]
    pub signature_update_overdue: Option<bool>,
    #[schema(required = true)]
    pub quick_scan_overdue: Option<bool>,
    #[schema(required = true)]
    pub product_status: Option<String>,
    #[schema(required = true)]
    pub signature_version: Option<String>,
    #[schema(required = true)]
    pub last_reported_date_time: Option<DateTime<Utc>>,
    pub standing: DefenderStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDefenderProtectionAssessment)]
pub struct DefenderProtectionAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub protected: u32,
    pub unprotected: u32,
    pub undecided: u32,
    pub devices: Vec<DefenderDeviceResult>,
}

/// Whether the operator's settings leave the device out of this check: its ID is excluded, or its
/// owner type is not included. Not for a device the check never covers, such as one managed by
/// Configuration Manager.
pub(super) fn left_out_by_settings(
    device: &ManagedDevice,
    parameters: &DefenderProtectionParameters,
) -> bool {
    if normalized_ids(&parameters.excluded_device_ids).contains(&device.id) {
        return true;
    }
    let owner = device
        .managed_device_owner_type
        .as_deref()
        .and_then(OwnerType::parse);
    let included = parameters
        .included_owner_types
        .as_deref()
        .filter(|owners| !owners.is_empty());
    !is_config_manager_agent(device.management_agent.as_deref())
        && matches!((owner, included), (Some(owner), Some(included)) if !included.contains(&owner))
}

fn evaluate_device(
    device: &ManagedDevice,
    protection: Option<&WindowsProtectionState>,
    device_error: Option<SourceError>,
    parameters: &DefenderProtectionParameters,
    excluded: &BTreeSet<String>,
    observed_at: DateTime<Utc>,
    check_product_status: bool,
) -> (DefenderStanding, String) {
    if excluded.contains(&device.id) {
        return (
            DefenderStanding::OutOfScope,
            "Excluded by operator device ID exclusion list.".to_owned(),
        );
    }
    if is_config_manager_agent(device.management_agent.as_deref()) {
        return (
            DefenderStanding::OutOfScope,
            "Out of scope: managed by Configuration Manager rather than standalone Intune."
                .to_owned(),
        );
    }
    let platform = match classify_graph_os(device.operating_system.as_deref()) {
        GraphOs::Platform(Platform::Windows) => Some(Platform::Windows),
        GraphOs::Platform(other) => {
            return (
                DefenderStanding::OutOfScope,
                format!(
                    "Out of scope: platform '{}' is not a Windows computer.",
                    other.as_str()
                ),
            );
        }
        GraphOs::OtherRecognized(label) => {
            return (
                DefenderStanding::OutOfScope,
                format!("Out of scope: platform '{label}' is not a Windows computer."),
            );
        }
        GraphOs::Unknown => None,
    };
    let owner = device
        .managed_device_owner_type
        .as_deref()
        .and_then(OwnerType::parse);
    let included_owners = parameters
        .included_owner_types
        .as_deref()
        .filter(|owners| !owners.is_empty());
    if let (Some(owner), Some(included)) = (owner, included_owners)
        && !included.contains(&owner)
    {
        return (
            DefenderStanding::OutOfScope,
            format!(
                "Out of scope: owner type '{}' is not in includedOwnerTypes.",
                owner.as_str()
            ),
        );
    }
    let (Some(days), Some(_)) = (parameters.max_days_since_last_sync, included_owners) else {
        return (
            DefenderStanding::NotDecided,
            "Not decided: a required operator parameter is not set.".to_owned(),
        );
    };
    if platform.is_none() {
        return (
            DefenderStanding::PlatformUnknown,
            "Intune returned an empty or unrecognized operatingSystem.".to_owned(),
        );
    }
    if owner.is_none() {
        return (
            DefenderStanding::OwnerTypeUnknown,
            "Intune returned an empty or unrecognized managedDeviceOwnerType.".to_owned(),
        );
    }
    let Some(state) = protection else {
        let reason = match device_error {
            Some(SourceError::DeadlineExceeded) => {
                "windowsProtectionState was not read for this Windows device before the run deadline expired."
                    .to_owned()
            }
            Some(SourceError::RateLimited) => {
                "windowsProtectionState was not read for this Windows device because Microsoft Graph returned HTTP 429 Too Many Requests."
                    .to_owned()
            }
            Some(SourceError::MissingPermission) => format!(
                "windowsProtectionState was not read for this Windows device because Microsoft Graph refused access (HTTP 403; grant {MANAGED_DEVICES_READ})."
            ),
            Some(SourceError::ExpiredCredential) => {
                "windowsProtectionState was not read for this Windows device because Microsoft Graph rejected the app credential (HTTP 401)."
                    .to_owned()
            }
            Some(SourceError::ResponseTooLarge) => format!(
                "Reading windowsProtectionState for this Windows device stopped because {}.",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
            Some(SourceError::Unavailable | SourceError::FailedPage) => {
                "Reading windowsProtectionState for this Windows device failed (Microsoft Graph unavailable or returned an unexpected response)."
                    .to_owned()
            }
            None => {
                "Intune returned no windowsProtectionState for this Windows device (empty, HTTP 204/404, or replaced by third-party anti-malware)."
                    .to_owned()
            }
        };
        return (DefenderStanding::ProtectionStateMissing, reason);
    };
    if state.last_reported_unparseable {
        return (
            DefenderStanding::ReportStale,
            "Intune returned an unparseable lastReportedDateTime in windowsProtectionState."
                .to_owned(),
        );
    }
    let Some(reported) = state.last_reported_date_time else {
        return (
            DefenderStanding::ReportStale,
            "windowsProtectionState has no lastReportedDateTime.".to_owned(),
        );
    };
    if reported > observed_at || !is_within_window(reported, observed_at, days) {
        return (
            DefenderStanding::ReportStale,
            format!(
                "windowsProtectionState lastReportedDateTime ({}) is outside the {days}-day operator window.",
                format_when(Some(reported), "never")
            ),
        );
    }

    let mut failures: Vec<String> = Vec::new();
    if state.malware_protection_enabled == Some(false) {
        failures.push("malwareProtectionEnabled=false".to_owned());
    }
    if state.real_time_protection_enabled == Some(false) {
        failures.push("realTimeProtectionEnabled=false".to_owned());
    }
    if state.tamper_protection_enabled == Some(false) {
        failures.push("tamperProtectionEnabled=false".to_owned());
    }
    if state.signature_update_overdue == Some(true) {
        failures.push("signatureUpdateOverdue=true".to_owned());
    }
    let product_status_verdict = if check_product_status {
        assess_defender_product_status(state.product_status.as_deref())
    } else {
        ProductStatusVerdict::Healthy
    };
    if let ProductStatusVerdict::Critical(ref flags) = product_status_verdict {
        failures.push(format!("productStatus={}", flags.join("|")));
    }
    if !failures.is_empty() {
        return (
            DefenderStanding::ProtectionOff,
            format!("Defender protection check failed: {}.", failures.join(", ")),
        );
    }
    let missing_booleans = state.malware_protection_enabled.is_none()
        || state.real_time_protection_enabled.is_none()
        || state.tamper_protection_enabled.is_none()
        || state.signature_update_overdue.is_none();
    let product_status_unknown = matches!(product_status_verdict, ProductStatusVerdict::Unknown);
    if missing_booleans || product_status_unknown {
        let reason = if product_status_unknown && !missing_booleans {
            match state
                .product_status
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(raw) => format!(
                    "windowsProtectionState reported an unrecognized productStatus ('{raw}'), so protection cannot be confirmed."
                ),
                None => "windowsProtectionState productStatus is missing or empty, so protection cannot be confirmed."
                    .to_owned(),
            }
        } else {
            "One or more required windowsProtectionState fields are null or unrecognized, so protection cannot be confirmed."
                .to_owned()
        };
        return (DefenderStanding::ProtectionFieldsUnknown, reason);
    }
    (
        DefenderStanding::Protected,
        if check_product_status {
            "Defender malware protection, real-time protection, and tamper protection are enabled with current signatures and healthy productStatus."
                .to_owned()
        } else {
            "Defender malware protection, real-time protection, and tamper protection are enabled with current signatures."
                .to_owned()
        },
    )
}

/// Evaluates `microsoft-intune.defender-protection-state@2` purely from `inputs` and `parameters`.
pub fn assess(
    inputs: &Snapshot,
    parameters: &DefenderProtectionParameters,
) -> DefenderProtectionAssessment {
    assess_with(inputs, parameters, true)
}

/// Replays historical `microsoft-intune.defender-protection-state@1` receipt assessments.
pub(crate) fn assess_v1(
    inputs: &Snapshot,
    parameters: &DefenderProtectionParameters,
) -> DefenderProtectionAssessment {
    assess_with(inputs, parameters, false)
}

fn assess_with(
    inputs: &Snapshot,
    parameters: &DefenderProtectionParameters,
    check_product_status: bool,
) -> DefenderProtectionAssessment {
    let excluded: BTreeSet<String> = normalized_ids(&parameters.excluded_device_ids)
        .into_iter()
        .collect();

    let mut devices: Vec<DefenderDeviceResult> = inputs
        .managed_devices
        .iter()
        .map(|device| {
            let protection = inputs
                .protection_states
                .get(&device.id)
                .and_then(|entry| entry.as_ref());
            let device_error = inputs.protection_state_errors.get(&device.id).copied();
            let (standing, reason) = evaluate_device(
                device,
                protection,
                device_error,
                parameters,
                &excluded,
                inputs.observed_at,
                check_product_status,
            );
            DefenderDeviceResult {
                id: device.id.clone(),
                device_name: device.device_name.clone(),
                serial_number: device.serial_number.clone(),
                operating_system: device.operating_system.clone(),
                os_version: device.os_version.clone(),
                user_principal_name: device.user_principal_name.clone(),
                malware_protection_enabled: protection.and_then(|s| s.malware_protection_enabled),
                real_time_protection_enabled: protection
                    .and_then(|s| s.real_time_protection_enabled),
                tamper_protection_enabled: protection.and_then(|s| s.tamper_protection_enabled),
                signature_update_overdue: protection.and_then(|s| s.signature_update_overdue),
                quick_scan_overdue: protection.and_then(|s| s.quick_scan_overdue),
                product_status: protection.and_then(|s| s.product_status.clone()),
                signature_version: protection.and_then(|s| s.signature_version.clone()),
                last_reported_date_time: protection.and_then(|s| s.last_reported_date_time),
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    devices.sort_by(|a, b| (&a.serial_number, &a.id).cmp(&(&b.serial_number, &b.id)));

    let in_scope_ids: BTreeSet<&str> = devices
        .iter()
        .filter(|device| device.standing != DefenderStanding::OutOfScope)
        .map(|device| device.id.as_str())
        .collect();
    let scoped_errors = scoped_protection_state_errors(
        inputs,
        parameters.included_owner_types.as_deref(),
        &in_scope_ids,
    );
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.managed_devices_error {
        coverage = coverage.and(!inputs.managed_devices.is_empty(), error.coverage_reason());
    }
    let observed_any = !inputs.protection_states.is_empty() || !inputs.managed_devices.is_empty();
    for reason in &scoped_errors.reasons {
        coverage = coverage.and(observed_any, *reason);
    }

    let mut protected: u32 = 0;
    let mut unprotected: u32 = 0;
    let mut undecided: u32 = 0;
    let mut overflow = false;
    for device in &devices {
        let ok = match device.standing {
            DefenderStanding::Protected => checked_increment(&mut protected),
            DefenderStanding::ProtectionOff => checked_increment(&mut unprotected),
            DefenderStanding::OutOfScope => true,
            _ => checked_increment(&mut undecided),
        };
        if !ok {
            overflow = true;
        }
    }
    let in_scope = protected
        .checked_add(unprotected)
        .and_then(|sum| sum.checked_add(undecided));
    if in_scope.is_none() {
        overflow = true;
    }
    let in_scope = in_scope.unwrap_or(u32::MAX);

    let missing_parameters = parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Device count overflowed while evaluating Defender protection state.".to_owned(),
        )
    } else if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Required operator parameters are unset: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else if unprotected > 0 {
        (
            Outcome::Failed,
            if check_product_status {
                format!(
                    "{unprotected} of {in_scope} managed Windows computers in scope report Defender protection off, overdue signatures, or critical productStatus failure flags."
                )
            } else {
                format!(
                    "{unprotected} of {in_scope} managed Windows computers in scope report Defender protection off or overdue signatures."
                )
            },
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Intune managedDevices or windowsProtectionState reads did not complete in full."
                .to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed Windows computers in scope have missing, incomplete, or stale windowsProtectionState data."
            ),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No managed Windows computers matched the configured owner types in scope.".to_owned(),
        )
    } else {
        (
            Outcome::Passed,
            if check_product_status {
                format!(
                    "All {protected} managed Windows computers in scope report Defender protection, real-time protection, tamper protection, current signatures, and healthy productStatus."
                )
            } else {
                format!(
                    "All {protected} managed Windows computers in scope report Defender protection, real-time protection, tamper protection, and current signatures."
                )
            },
        )
    };

    DefenderProtectionAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        protected,
        unprotected,
        undecided,
        devices,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DefenderOwnerBucket {
    owner_type: Option<OwnerType>,
    protected: u32,
    oldest_protected_report_at: Option<DateTime<Utc>>,
    unprotected: u32,
    newest_unprotected_report_at: Option<DateTime<Utc>>,
    undecided: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DefenderProtectionJudged {
    excluded_device_ids: Vec<String>,
    windows_by_owner: Vec<DefenderOwnerBucket>,
}

impl DefenderProtectionJudged {
    fn from_inputs(inputs: &Snapshot, parameters: &DefenderProtectionParameters) -> Self {
        let excluded_device_ids = normalized_ids(&parameters.excluded_device_ids);
        let excluded_set: BTreeSet<&str> = excluded_device_ids.iter().map(String::as_str).collect();
        let mut by_owner: BTreeMap<Option<OwnerType>, DefenderOwnerBucket> = BTreeMap::new();

        for device in &inputs.managed_devices {
            if excluded_set.contains(device.id.as_str())
                || is_config_manager_agent(device.management_agent.as_deref())
            {
                continue;
            }
            let platform = match classify_graph_os(device.operating_system.as_deref()) {
                GraphOs::Platform(Platform::Windows) => Some(Platform::Windows),
                GraphOs::Platform(_) | GraphOs::OtherRecognized(_) => continue,
                GraphOs::Unknown => None,
            };
            let owner_type = device
                .managed_device_owner_type
                .as_deref()
                .and_then(OwnerType::parse);
            let bucket = by_owner
                .entry(owner_type)
                .or_insert_with(|| DefenderOwnerBucket {
                    owner_type,
                    ..Default::default()
                });
            if platform.is_none() || owner_type.is_none() {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            }
            let Some(state) = inputs
                .protection_states
                .get(&device.id)
                .and_then(|entry| entry.as_ref())
            else {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            };
            if state.last_reported_unparseable
                || state.last_reported_date_time.is_none()
                || state
                    .last_reported_date_time
                    .is_some_and(|reported| reported > inputs.observed_at)
            {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            }
            let reported = state.last_reported_date_time.expect("checked above");
            let product_status_verdict =
                assess_defender_product_status(state.product_status.as_deref());
            let failed = state.malware_protection_enabled == Some(false)
                || state.real_time_protection_enabled == Some(false)
                || state.tamper_protection_enabled == Some(false)
                || state.signature_update_overdue == Some(true)
                || matches!(product_status_verdict, ProductStatusVerdict::Critical(_));
            let complete = state.malware_protection_enabled.is_some()
                && state.real_time_protection_enabled.is_some()
                && state.tamper_protection_enabled.is_some()
                && state.signature_update_overdue.is_some()
                && matches!(product_status_verdict, ProductStatusVerdict::Healthy);
            if failed {
                let _ = checked_increment(&mut bucket.unprotected);
                bucket.newest_unprotected_report_at = Some(
                    bucket
                        .newest_unprotected_report_at
                        .map_or(reported, |newest| newest.max(reported)),
                );
            } else if complete {
                let _ = checked_increment(&mut bucket.protected);
                bucket.oldest_protected_report_at = Some(
                    bucket
                        .oldest_protected_report_at
                        .map_or(reported, |oldest| oldest.min(reported)),
                );
            } else {
                let _ = checked_increment(&mut bucket.undecided);
            }
        }

        Self {
            excluded_device_ids,
            windows_by_owner: by_owner.into_values().collect(),
        }
    }

    fn consistent(&self, expected_excluded: &[String], finished_at: DateTime<Utc>) -> bool {
        if self.excluded_device_ids != expected_excluded {
            return false;
        }
        let mut seen_owners = BTreeSet::new();
        let mut total: Option<u32> = Some(0);
        for bucket in &self.windows_by_owner {
            if !seen_owners.insert(bucket.owner_type) {
                return false;
            }
            if (bucket.protected > 0) != bucket.oldest_protected_report_at.is_some()
                || (bucket.unprotected > 0) != bucket.newest_unprotected_report_at.is_some()
                || (bucket.protected == 0 && bucket.unprotected == 0 && bucket.undecided == 0)
            {
                return false;
            }
            if bucket
                .oldest_protected_report_at
                .is_some_and(|ts| ts > finished_at)
                || bucket
                    .newest_unprotected_report_at
                    .is_some_and(|ts| ts > finished_at)
            {
                return false;
            }
            if bucket.owner_type.is_none() && (bucket.protected > 0 || bucket.unprotected > 0) {
                return false;
            }
            total = total
                .and_then(|sum| sum.checked_add(bucket.protected))
                .and_then(|sum| sum.checked_add(bucket.unprotected))
                .and_then(|sum| sum.checked_add(bucket.undecided));
        }
        total.is_some()
    }

    fn outcome(
        &self,
        parameters: &DefenderProtectionParameters,
        finished_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let (Some(days), Some(owners)) = (
            parameters.max_days_since_last_sync,
            parameters
                .included_owner_types
                .as_deref()
                .filter(|owners| !owners.is_empty()),
        ) else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let mut has_in_scope = false;
        let mut has_undecided = false;
        let mut has_unprotected = false;
        for bucket in &self.windows_by_owner {
            if let Some(owner) = bucket.owner_type
                && !owners.contains(&owner)
            {
                continue;
            }
            has_in_scope = true;
            if bucket.owner_type.is_none() || bucket.undecided > 0 {
                has_undecided = true;
            }
            if let Some(newest) = bucket.newest_unprotected_report_at {
                if finished_at - newest <= window {
                    has_unprotected = true;
                } else {
                    has_undecided = true;
                }
            }
            if let Some(oldest) = bucket.oldest_protected_report_at
                && finished_at - oldest > window
            {
                has_undecided = true;
            }
        }
        Some(if has_unprotected {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_defender_protection(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(DEFENDER_PROTECTION_PARAMETERS.parameters)
    {
        return None;
    }
    let parameters = DefenderProtectionParameters::from_settings(&judged.settings);
    let expected_excluded = normalized_ids(&parameters.excluded_device_ids);
    let inputs = serde_json::from_value::<DefenderProtectionJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&expected_excluded, judged.finished_at))?;
    inputs.outcome(&parameters, judged.finished_at)
}

fn bool_str(value: Option<bool>) -> &'static str {
    value.map_or("null", |flag| if flag { "true" } else { "false" })
}

fn device_observation(device: &DefenderDeviceResult, observed_at: DateTime<Utc>) -> Observation {
    let label = device
        .device_name
        .as_deref()
        .or(device.serial_number.as_deref())
        .unwrap_or(&device.id);
    Observation {
        key: format!("device-{}", device.id),
        label: format!("Windows device {label}"),
        detail: format!(
            "ID {}; serial {}; user {}; malwareProtection={}; realTimeProtection={}; tamperProtection={}; signatureOverdue={}; quickScanOverdue={}; productStatus={}; signatureVersion={}; lastReported={}. {}",
            device.id,
            device.serial_number.as_deref().unwrap_or("unknown"),
            device.user_principal_name.as_deref().unwrap_or("unknown"),
            bool_str(device.malware_protection_enabled),
            bool_str(device.real_time_protection_enabled),
            bool_str(device.tamper_protection_enabled),
            bool_str(device.signature_update_overdue),
            bool_str(device.quick_scan_overdue),
            device.product_status.as_deref().unwrap_or("unknown"),
            device.signature_version.as_deref().unwrap_or("unknown"),
            format_when(device.last_reported_date_time, "never"),
            device.reason,
        ),
        source: format!(
            "{SOURCE}, managedDevices/{}/windowsProtectionState",
            device.id
        ),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for `microsoft-intune.defender-protection-state`.
pub fn result(
    workspace: &str,
    inputs: &Snapshot,
    assessment: &DefenderProtectionAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = DefenderProtectionParameters::from_settings(settings);
    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Microsoft Defender protection state summary".to_owned(),
        detail: format!(
            "{} of {} managed Windows computers in scope protected; {} unprotected, {} undecided. {}",
            assessment.protected,
            assessment.in_scope,
            assessment.unprotected,
            assessment.undecided,
            assessment.reason
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    if let Some(error) = inputs.managed_devices_error {
        facts.push(source_error_observation(
            "source-managed-devices".to_owned(),
            "GET /v1.0/deviceManagement/managedDevices",
            MANAGED_DEVICES_READ,
            error,
            finished_at,
        ));
    }
    let in_scope_ids: BTreeSet<&str> = assessment
        .devices
        .iter()
        .filter(|device| device.standing != DefenderStanding::OutOfScope)
        .map(|device| device.id.as_str())
        .collect();
    let scoped_errors = scoped_protection_state_errors(
        inputs,
        parameters.included_owner_types.as_deref(),
        &in_scope_ids,
    );
    if let Some(observation) = protection_state_error_observation(&scoped_errors, finished_at) {
        facts.push(observation);
    }
    for name in &assessment.missing_parameters {
        facts.push(missing_parameter_observation(name, finished_at));
    }

    let judged = serde_json::to_value(DefenderProtectionJudged::from_inputs(inputs, &parameters))
        .unwrap_or_default();
    let blocking_settings = parameters.missing_keys();
    let mut listed: Vec<&DefenderDeviceResult> = assessment
        .devices
        .iter()
        .filter(|device| device.standing != DefenderStanding::OutOfScope)
        .collect();
    listed.sort_by_key(|device| match device.standing {
        DefenderStanding::ProtectionOff => 0,
        DefenderStanding::Protected => 2,
        _ => 1,
    });

    let result = fit_check_result(workspace, listed.len(), |kept| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|device| device_observation(device, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "devices-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more Windows devices in scope are counted above and kept in the run receipt.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: DEFENDER_PROTECTION_STATE,
                target: Target {
                    id: inputs.tenant_id.clone(),
                    name: format!("Microsoft Intune tenant {}", inputs.tenant_id),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "managedDevices".to_owned(),
                        "windowsProtectionState".to_owned(),
                    ],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at: started_at.min(finished_at),
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "Microsoft Defender protection state of {} Intune Windows computers in scope.",
                assessment.in_scope
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    });
    super::with_failed_devices(
        workspace,
        result,
        assessment.coverage == CoverageState::Complete
            && listed.iter().all(|device| {
                device.malware_protection_enabled.is_some()
                    && device.real_time_protection_enabled.is_some()
                    && device.tamper_protection_enabled.is_some()
                    && device.signature_update_overdue.is_some()
                    && !matches!(
                        assess_defender_product_status(device.product_status.as_deref()),
                        ProductStatusVerdict::Unknown
                    )
            }),
        listed.iter().map(|device| {
            let name = device
                .device_name
                .as_deref()
                .or(device.serial_number.as_deref());
            (device.id.as_str(), name, device.outcome)
        }),
    )
}
