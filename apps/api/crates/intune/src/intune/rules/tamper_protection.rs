//! Rule 4 (`IAN-524`): `microsoft-intune.defender-tamper-protection@1`.
//!
//! Standalone check verifying that every managed Windows computer in scope in standalone Intune
//! reports Microsoft Defender Tamper Protection enabled (`tamperProtectionEnabled == true`) with
//! fresh device sync (`lastSyncDateTime`) and protection-state reporting (`lastReportedDateTime`)
//! within the operator's last-sync window. Reuses the `windowsProtectionState` read already made
//! under `DeviceManagementManagedDevices.Read.All` with no new Graph endpoint or permission.
//!
//! Partial-coverage caveat: verifies local Microsoft Defender Tamper Protection preventing local
//! tampering with Defender security and telemetry settings, and does not verify Windows Event Log
//! ACLs (`ChannelAccess` / `wevtutil`) or centralised SIEM/archive immutability.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    COLLECTOR_VERSION, EXCLUDED_DEVICE_IDS, INCLUDED_OWNER_TYPES,
    INCLUDED_OWNER_TYPES_RESEARCH_NAME, MAX_DAYS_SINCE_LAST_SYNC,
    MAX_DAYS_SINCE_LAST_SYNC_RESEARCH_NAME, Outcome, SOURCE, checked_increment,
    defender::DefenderStanding, fit_check_result, is_within_window, missing_parameter_observation,
    normalized_ids, protection_state_error_observation, scoped_protection_state_errors,
    source_error_observation,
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
            GraphOs, MANAGED_DEVICES_READ, OwnerType, Platform, classify_graph_os,
            is_config_manager_agent,
        },
    },
    test_settings::{RuleParameters, Settings},
};

pub const RULE_VERSION: &str = "microsoft-intune.defender-tamper-protection@1";

pub const DEFENDER_TAMPER_PROTECTION: RuleIdentity = RuleIdentity {
    id: "microsoft-intune.defender-tamper-protection",
    version: RULE_VERSION,
    provider: Provider::Intune,
    permissions: &[MANAGED_DEVICES_READ],
    check_prefix: "intune-defender-tamper",
    record_addressed: true,
    title: "Microsoft Defender Tamper Protection on Intune Windows devices",
    statement: "Every managed Windows computer in scope in Microsoft Intune must report Microsoft Defender Tamper Protection enabled (tamperProtectionEnabled = true) with fresh device sync (lastSyncDateTime) and protection-state reporting (lastReportedDateTime) within the operator's last-sync window. This check verifies local tamper protection for Microsoft Defender security and telemetry settings; it does not verify Windows Event Log ACLs (ChannelAccess / wevtutil) or centralised SIEM or archive immutability.",
};

pub const CATALOG_DEFENDER_TAMPER_PROTECTION: CatalogRule = CatalogRule {
    rule: DEFENDER_TAMPER_PROTECTION,
    resource_scope: "Managed Windows computers of one standalone Microsoft Intune tenant in the operator's owner types, minus excluded devices.",
    how_to_fix: "Enable Microsoft Defender Tamper Protection for managed Windows devices through Intune (Endpoint security > Antivirus > Windows Security experience > Tamper protection = On) or the Microsoft Defender portal. When evidence is insufficient, grant DeviceManagementManagedDevices.Read.All with admin consent and set Last-sync window and Owner types in scope in this test's Settings section (devices without Defender telemetry or running third-party anti-malware that replaces Defender stay undecided here). Verify Windows Event Log ACLs (ChannelAccess / wevtutil) and centralised SIEM or archive immutability separately.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Checks that managed Windows computers in scope have Microsoft Defender Tamper Protection enabled. Reads Microsoft Graph v1.0 managedDevices and per-device windowsProtectionState under DeviceManagementManagedDevices.Read.All to verify tamperProtectionEnabled = true with fresh lastSyncDateTime and lastReportedDateTime within the operator's last-sync window. Verifies local protection of Defender settings and telemetry only; does not verify Windows Event Log ACLs (ChannelAccess / wevtutil) or centralised SIEM or archive immutability.",
        passes_when: "All required parameters are set, managedDevices and in-scope per-device windowsProtectionState reads completed in full, at least one Windows computer is in scope, and every Windows computer in scope reports tamperProtectionEnabled = true with both lastSyncDateTime and lastReportedDateTime within the operator's last-sync window.",
        fails_when: "Any Windows computer in scope reports tamperProtectionEnabled = false with fresh lastSyncDateTime and lastReportedDateTime within the operator's last-sync window.",
        insufficient_when: "maxDaysSinceLastSync or includedOwnerTypes is unset, DeviceManagementManagedDevices.Read.All is missing, credentials expired, Microsoft Graph returned HTTP 429 or incomplete @odata.nextLink pagination or a failed per-device read, no Windows computers are in scope, or any Windows computer in scope has missing/empty windowsProtectionState, null tamperProtectionEnabled, stale/missing/invalid lastSyncDateTime or lastReportedDateTime, or unknown owner type/platform.",
        ..RuleVersion::BASE
    }],
};

pub const DEFENDER_TAMPER_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: DEFENDER_TAMPER_PROTECTION.id,
    parameters: &[
        MAX_DAYS_SINCE_LAST_SYNC,
        INCLUDED_OWNER_TYPES,
        EXCLUDED_DEVICE_IDS,
    ],
};

pub const JUDGE: Judge = Judge {
    rule_id: DEFENDER_TAMPER_PROTECTION.id,
    rule_version: DEFENDER_TAMPER_PROTECTION.version,
    judge: judge_defender_tamper,
};

/// Operator parameters resolved for `microsoft-intune.defender-tamper-protection`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDefenderTamperParameters)]
pub struct DefenderTamperParameters {
    #[schema(required = true)]
    pub max_days_since_last_sync: Option<u16>,
    #[schema(required = true)]
    pub included_owner_types: Option<Vec<OwnerType>>,
    pub excluded_device_ids: Vec<String>,
}

impl DefenderTamperParameters {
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

/// Per-device Defender Tamper Protection evidence entry (`id`, `deviceName`, `serialNumber`,
/// `osVersion`, `lastSyncDateTime`, `lastReportedDateTime`, `tamperProtectionEnabled`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDefenderTamperDeviceResult)]
pub struct DefenderTamperDeviceResult {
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
    pub last_sync_date_time: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_reported_date_time: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub tamper_protection_enabled: Option<bool>,
    pub standing: DefenderStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

/// Overall assessment of `microsoft-intune.defender-tamper-protection@1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDefenderTamperAssessment)]
pub struct DefenderTamperAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub protected: u32,
    pub unprotected: u32,
    pub undecided: u32,
    pub devices: Vec<DefenderTamperDeviceResult>,
}

fn device_label(device: &ManagedDevice) -> &str {
    device
        .device_name
        .as_deref()
        .or(device.serial_number.as_deref())
        .unwrap_or(&device.id)
}

fn format_affected_devices(devices: &[&DefenderTamperDeviceResult]) -> String {
    const LIMIT: usize = 5;
    let sample: Vec<String> = devices
        .iter()
        .take(LIMIT)
        .map(|device| match device.device_name.as_deref() {
            Some(name) if name != device.id => format!("{name} ({})", device.id),
            _ => device.id.clone(),
        })
        .collect();
    if devices.len() > LIMIT {
        format!("{}, and {} more", sample.join(", "), devices.len() - LIMIT)
    } else {
        sample.join(", ")
    }
}

fn evaluate_device(
    device: &ManagedDevice,
    protection: Option<&WindowsProtectionState>,
    device_error: Option<SourceError>,
    parameters: &DefenderTamperParameters,
    excluded: &BTreeSet<String>,
    observed_at: DateTime<Utc>,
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
    let label = device_label(device);
    if platform.is_none() {
        return (
            DefenderStanding::PlatformUnknown,
            format!(
                "Managed device '{label}' ({}) returned an empty or unrecognized operatingSystem.",
                device.id
            ),
        );
    }
    if owner.is_none() {
        return (
            DefenderStanding::OwnerTypeUnknown,
            format!(
                "Windows device '{label}' ({}) returned an empty or unrecognized managedDeviceOwnerType.",
                device.id
            ),
        );
    }
    if device.last_sync_unparseable {
        return (
            DefenderStanding::ReportStale,
            format!(
                "Windows device '{label}' ({}) returned an unparseable lastSyncDateTime.",
                device.id
            ),
        );
    }
    let Some(synced) = device.last_sync_date_time else {
        return (
            DefenderStanding::ReportStale,
            format!(
                "Windows device '{label}' ({}) has no lastSyncDateTime recorded in Intune.",
                device.id
            ),
        );
    };
    if synced > observed_at || !is_within_window(synced, observed_at, days) {
        return (
            DefenderStanding::ReportStale,
            format!(
                "Windows device '{label}' ({}) lastSyncDateTime ({}) is outside the {days}-day operator window.",
                device.id,
                format_when(Some(synced), "never")
            ),
        );
    }
    let Some(state) = protection else {
        let reason = match device_error {
            Some(SourceError::DeadlineExceeded) => format!(
                "windowsProtectionState was not read for Windows device '{label}' ({}) before the run deadline expired.",
                device.id
            ),
            Some(SourceError::RateLimited) => format!(
                "windowsProtectionState was not read for Windows device '{label}' ({}) because Microsoft Graph returned HTTP 429 Too Many Requests.",
                device.id
            ),
            Some(SourceError::MissingPermission) => format!(
                "windowsProtectionState was not read for Windows device '{label}' ({}) because Microsoft Graph refused access (HTTP 403; grant {MANAGED_DEVICES_READ}).",
                device.id
            ),
            Some(SourceError::ExpiredCredential) => format!(
                "windowsProtectionState was not read for Windows device '{label}' ({}) because Microsoft Graph rejected the app credential (HTTP 401).",
                device.id
            ),
            Some(SourceError::ResponseTooLarge) => format!(
                "Reading windowsProtectionState for Windows device '{label}' ({}) stopped because {}.",
                device.id,
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
            Some(SourceError::Unavailable | SourceError::FailedPage) => format!(
                "Reading windowsProtectionState for Windows device '{label}' ({}) failed (Microsoft Graph unavailable or returned an unexpected response).",
                device.id
            ),
            None => format!(
                "Intune returned no windowsProtectionState for Windows device '{label}' ({}) (empty, HTTP 204/404, or replaced by third-party anti-malware).",
                device.id
            ),
        };
        return (DefenderStanding::ProtectionStateMissing, reason);
    };
    if state.last_reported_unparseable {
        return (
            DefenderStanding::ReportStale,
            format!(
                "Windows device '{label}' ({}) returned an unparseable lastReportedDateTime in windowsProtectionState.",
                device.id
            ),
        );
    }
    let Some(reported) = state.last_reported_date_time else {
        return (
            DefenderStanding::ReportStale,
            format!(
                "Windows device '{label}' ({}) has no lastReportedDateTime in windowsProtectionState.",
                device.id
            ),
        );
    };
    if reported > observed_at || !is_within_window(reported, observed_at, days) {
        return (
            DefenderStanding::ReportStale,
            format!(
                "Windows device '{label}' ({}) windowsProtectionState lastReportedDateTime ({}) is outside the {days}-day operator window.",
                device.id,
                format_when(Some(reported), "never")
            ),
        );
    }
    match state.tamper_protection_enabled {
        Some(true) => (
            DefenderStanding::Protected,
            "Microsoft Defender Tamper Protection is enabled (tamperProtectionEnabled = true) with fresh device sync and protection state report."
                .to_owned(),
        ),
        Some(false) => (
            DefenderStanding::ProtectionOff,
            format!(
                "Microsoft Defender Tamper Protection is disabled (tamperProtectionEnabled = false) on Windows device '{label}' ({}).",
                device.id
            ),
        ),
        None => (
            DefenderStanding::ProtectionFieldsUnknown,
            format!(
                "windowsProtectionState returned tamperProtectionEnabled = null for Windows device '{label}' ({}), so tamper protection cannot be confirmed.",
                device.id
            ),
        ),
    }
}

/// Evaluates `microsoft-intune.defender-tamper-protection@1` purely from `inputs` and
/// `parameters`.
pub fn assess(
    inputs: &Snapshot,
    parameters: &DefenderTamperParameters,
) -> DefenderTamperAssessment {
    let excluded: BTreeSet<String> = normalized_ids(&parameters.excluded_device_ids)
        .into_iter()
        .collect();

    let mut devices: Vec<DefenderTamperDeviceResult> = inputs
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
            );
            DefenderTamperDeviceResult {
                id: device.id.clone(),
                device_name: device.device_name.clone(),
                serial_number: device.serial_number.clone(),
                operating_system: device.operating_system.clone(),
                os_version: device.os_version.clone(),
                user_principal_name: device.user_principal_name.clone(),
                last_sync_date_time: device.last_sync_date_time,
                last_reported_date_time: protection.and_then(|s| s.last_reported_date_time),
                tamper_protection_enabled: protection.and_then(|s| s.tamper_protection_enabled),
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
    let missing_managed_devices_perm = inputs.managed_devices_error
        == Some(SourceError::MissingPermission)
        || scoped_errors
            .reasons
            .contains(&CoverageReason::MissingPermission);

    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Device count overflowed while evaluating Defender Tamper Protection.".to_owned(),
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
        let failing: Vec<&DefenderTamperDeviceResult> = devices
            .iter()
            .filter(|device| device.standing == DefenderStanding::ProtectionOff)
            .collect();
        (
            Outcome::Failed,
            format!(
                "{unprotected} of {in_scope} managed Windows computers in scope report tamperProtectionEnabled = false ({}).",
                format_affected_devices(&failing)
            ),
        )
    } else if coverage.state() != CoverageState::Complete {
        let detail = if missing_managed_devices_perm {
            format!(
                "Microsoft Graph refused access (missing {MANAGED_DEVICES_READ} or standalone Intune licence) while reading managedDevices or windowsProtectionState."
            )
        } else {
            "Intune managedDevices or windowsProtectionState reads did not complete in full."
                .to_owned()
        };
        (Outcome::InsufficientEvidence, detail)
    } else if undecided > 0 {
        let affected: Vec<&DefenderTamperDeviceResult> = devices
            .iter()
            .filter(|device| {
                !matches!(
                    device.standing,
                    DefenderStanding::Protected
                        | DefenderStanding::ProtectionOff
                        | DefenderStanding::OutOfScope
                )
            })
            .collect();
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed Windows computers in scope have missing, null, or stale tamper protection evidence ({}).",
                format_affected_devices(&affected)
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
            format!(
                "All {protected} managed Windows computers in scope report Microsoft Defender Tamper Protection enabled (tamperProtectionEnabled = true) within the operator's last-sync window."
            ),
        )
    };

    DefenderTamperAssessment {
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
struct DefenderTamperOwnerBucket {
    owner_type: Option<OwnerType>,
    protected: u32,
    oldest_protected_at: Option<DateTime<Utc>>,
    unprotected: u32,
    newest_unprotected_at: Option<DateTime<Utc>>,
    undecided: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DefenderTamperJudged {
    excluded_device_ids: Vec<String>,
    windows_by_owner: Vec<DefenderTamperOwnerBucket>,
}

impl DefenderTamperJudged {
    fn from_inputs(inputs: &Snapshot, parameters: &DefenderTamperParameters) -> Self {
        let excluded_device_ids = normalized_ids(&parameters.excluded_device_ids);
        let excluded_set: BTreeSet<&str> = excluded_device_ids.iter().map(String::as_str).collect();
        let mut by_owner: BTreeMap<Option<OwnerType>, DefenderTamperOwnerBucket> = BTreeMap::new();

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
                .or_insert_with(|| DefenderTamperOwnerBucket {
                    owner_type,
                    ..Default::default()
                });
            if platform.is_none() || owner_type.is_none() {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            }
            let Some(synced) = device.last_sync_date_time else {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            };
            if device.last_sync_unparseable || synced > inputs.observed_at {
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
            let Some(reported) = state.last_reported_date_time else {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            };
            if state.last_reported_unparseable || reported > inputs.observed_at {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            }
            let effective = synced.min(reported);
            match state.tamper_protection_enabled {
                Some(false) => {
                    let _ = checked_increment(&mut bucket.unprotected);
                    bucket.newest_unprotected_at = Some(
                        bucket
                            .newest_unprotected_at
                            .map_or(effective, |newest| newest.max(effective)),
                    );
                }
                Some(true) => {
                    let _ = checked_increment(&mut bucket.protected);
                    bucket.oldest_protected_at = Some(
                        bucket
                            .oldest_protected_at
                            .map_or(effective, |oldest| oldest.min(effective)),
                    );
                }
                None => {
                    let _ = checked_increment(&mut bucket.undecided);
                }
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
            if (bucket.protected > 0) != bucket.oldest_protected_at.is_some()
                || (bucket.unprotected > 0) != bucket.newest_unprotected_at.is_some()
                || (bucket.protected == 0 && bucket.unprotected == 0 && bucket.undecided == 0)
            {
                return false;
            }
            if bucket
                .oldest_protected_at
                .is_some_and(|ts| ts > finished_at)
                || bucket
                    .newest_unprotected_at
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
        parameters: &DefenderTamperParameters,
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
            if let Some(newest) = bucket.newest_unprotected_at {
                if finished_at - newest <= window {
                    has_unprotected = true;
                } else {
                    has_undecided = true;
                }
            }
            if let Some(oldest) = bucket.oldest_protected_at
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

fn judge_defender_tamper(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(DEFENDER_TAMPER_PARAMETERS.parameters)
    {
        return None;
    }
    let parameters = DefenderTamperParameters::from_settings(&judged.settings);
    let expected_excluded = normalized_ids(&parameters.excluded_device_ids);
    let inputs = serde_json::from_value::<DefenderTamperJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&expected_excluded, judged.finished_at))?;
    inputs.outcome(&parameters, judged.finished_at)
}

fn bool_str(value: Option<bool>) -> &'static str {
    value.map_or("null", |flag| if flag { "true" } else { "false" })
}

fn device_observation(
    device: &DefenderTamperDeviceResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let label = device
        .device_name
        .as_deref()
        .or(device.serial_number.as_deref())
        .unwrap_or(&device.id);
    let prefix = if device.standing == DefenderStanding::PlatformUnknown {
        "Managed device"
    } else {
        "Windows device"
    };
    Observation {
        key: format!("device-{}", device.id),
        label: format!("{prefix} {label}"),
        detail: format!(
            "ID {}; deviceName {}; serial {}; osVersion {}; lastSync={}; lastReported={}; tamperProtectionEnabled={}. {}",
            device.id,
            device.device_name.as_deref().unwrap_or("unknown"),
            device.serial_number.as_deref().unwrap_or("unknown"),
            device.os_version.as_deref().unwrap_or("unknown"),
            format_when(device.last_sync_date_time, "never"),
            format_when(device.last_reported_date_time, "never"),
            bool_str(device.tamper_protection_enabled),
            device.reason,
        ),
        source: format!(
            "{SOURCE}, managedDevices/{}/windowsProtectionState",
            device.id
        ),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for
/// `microsoft-intune.defender-tamper-protection@1`.
pub fn result(
    workspace: &str,
    inputs: &Snapshot,
    assessment: &DefenderTamperAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = DefenderTamperParameters::from_settings(settings);
    let mut facts = vec![
        Observation {
            key: "summary".to_owned(),
            label: "Microsoft Defender Tamper Protection summary".to_owned(),
            detail: format!(
                "{} of {} managed Windows computers in scope have Tamper Protection enabled; {} disabled, {} undecided. {}",
                assessment.protected,
                assessment.in_scope,
                assessment.unprotected,
                assessment.undecided,
                assessment.reason
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
        Observation {
            key: "scope-caveat".to_owned(),
            label: "Coverage scope".to_owned(),
            detail: "Verifies Microsoft Defender Tamper Protection (tamperProtectionEnabled) on managed Windows devices to prevent local tampering with Defender security and telemetry settings. Does not verify Windows Event Log ACLs (ChannelAccess / wevtutil) or centralised SIEM or archive immutability."
                .to_owned(),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        },
    ];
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

    let judged = serde_json::to_value(DefenderTamperJudged::from_inputs(inputs, &parameters))
        .unwrap_or_default();
    let blocking_settings = parameters.missing_keys();
    let mut listed: Vec<&DefenderTamperDeviceResult> = assessment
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
                rule: DEFENDER_TAMPER_PROTECTION,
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
                "Microsoft Defender Tamper Protection of {} Intune Windows computers in scope.",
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
        assessment.coverage == CoverageState::Complete,
        listed.iter().map(|device| {
            let name = device
                .device_name
                .as_deref()
                .or(device.serial_number.as_deref());
            (device.id.as_str(), name, device.outcome)
        }),
    )
}
