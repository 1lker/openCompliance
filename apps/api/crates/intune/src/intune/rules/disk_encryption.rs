//! Rule 1 (`IAN-221`): `microsoft-intune.disk-encryption@1`.
//!
//! Checks that every managed company/in-scope device in standalone Intune reports
//! `managedDevice.isEncrypted == true` and synced within the operator's last-sync window.
//! A missing permission, failed page, `isEncrypted == null`, or stale sync is always
//! `insufficient_evidence`, never a pass.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    COLLECTOR_VERSION, EXCLUDED_DEVICE_IDS, INCLUDED_OWNER_TYPES,
    INCLUDED_OWNER_TYPES_RESEARCH_NAME, INCLUDED_PLATFORMS, INCLUDED_PLATFORMS_RESEARCH_NAME,
    MAX_DAYS_SINCE_LAST_SYNC, MAX_DAYS_SINCE_LAST_SYNC_RESEARCH_NAME, Outcome, SOURCE,
    checked_increment, fit_check_result, is_within_window, missing_parameter_observation,
    normalized_ids, source_error_observation,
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
        collect::{ManagedDevice, Snapshot},
        constants::{
            GraphOs, MANAGED_DEVICES_READ, OwnerType, Platform, classify_graph_os,
            is_config_manager_agent,
        },
    },
    test_settings::{RuleParameters, Settings},
};

pub const RULE_VERSION: &str = "microsoft-intune.disk-encryption@1";

pub const DISK_ENCRYPTION: RuleIdentity = RuleIdentity {
    id: "microsoft-intune.disk-encryption",
    version: RULE_VERSION,
    provider: Provider::Intune,
    permissions: &[MANAGED_DEVICES_READ],
    check_prefix: "intune-disk-encryption",
    record_addressed: true,
    title: "Disk encryption on Intune managed devices",
    statement: "Every managed device in scope across the operator-selected Intune platforms (windows, macos, ios, ipados, android, linux) must report managedDevice.isEncrypted = true and have synced within the operator's last-sync window. Microsoft Graph managedDevice.isEncrypted is a platform-reported boolean that does not distinguish the encryption mechanism (such as BitLocker, FileVault, or third-party encryption), secondary fixed data drives, or recovery-key escrow.",
};

pub const CATALOG_DISK_ENCRYPTION: CatalogRule = CatalogRule {
    rule: DISK_ENCRYPTION,
    resource_scope: "Managed devices of one standalone Microsoft Intune tenant in the operator's platforms and owner types, minus excluded devices.",
    how_to_fix: "Deploy encryption and compliance policies for your operator-selected Intune platforms (windows, macos, ios, ipados, android, linux — for example BitLocker on Windows, FileVault on macOS, passcode-backed encryption on iOS/iPadOS, or platform disk/file encryption on Android and Linux), and restart newly encrypted Windows devices so boot attestation updates. Verify the specific encryption mechanism, secondary fixed data drives, and recovery-key escrow separately, because managedDevice.isEncrypted is a platform-reported boolean only. When evidence is insufficient, grant DeviceManagementManagedDevices.Read.All with admin consent and set Last-sync window, Owner types in scope, and Platforms in scope in this test's Settings section.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Reads managedDevice.isEncrypted and lastSyncDateTime for every managed device in standalone Intune via Microsoft Graph v1.0 GET /deviceManagement/managedDevices across the operator-selected platforms (windows, macos, ios, ipados, android, linux), owner types, and excluded device IDs. managedDevice.isEncrypted is a platform-reported boolean that does not prove the encryption mechanism (such as BitLocker, FileVault, or third-party encryption), secondary fixed data drives, or recovery-key escrow.",
        passes_when: "All required parameters are set, the managedDevices listing completed in full, at least one device is in scope, and every device in scope reports isEncrypted = true and synced within the operator's last-sync window.",
        fails_when: "Any device in scope reports isEncrypted = false with a sync within the operator's last-sync window.",
        insufficient_when: "Any required parameter (maxDaysSinceLastSync, includedOwnerTypes, includedPlatforms) is unset or leaves zero devices in scope, DeviceManagementManagedDevices.Read.All is missing, credentials expired, Microsoft Graph returned HTTP 429 or a failed page, or any device in scope has isEncrypted = null, unknown owner type/platform, or a stale/missing/invalid lastSyncDateTime.",
        ..RuleVersion::BASE
    }],
};

pub const DISK_ENCRYPTION_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: DISK_ENCRYPTION.id,
    parameters: &[
        MAX_DAYS_SINCE_LAST_SYNC,
        INCLUDED_OWNER_TYPES,
        INCLUDED_PLATFORMS,
        EXCLUDED_DEVICE_IDS,
    ],
};

pub const JUDGE: Judge = Judge {
    rule_id: DISK_ENCRYPTION.id,
    rule_version: DISK_ENCRYPTION.version,
    judge: judge_disk_encryption,
};

/// Operator parameters resolved for `microsoft-intune.disk-encryption`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDiskEncryptionParameters)]
pub struct DiskEncryptionParameters {
    #[schema(required = true)]
    pub max_days_since_last_sync: Option<u16>,
    #[schema(required = true)]
    pub included_owner_types: Option<Vec<OwnerType>>,
    #[schema(required = true)]
    pub included_platforms: Option<Vec<Platform>>,
    pub excluded_device_ids: Vec<String>,
}

impl DiskEncryptionParameters {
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
        let included_platforms = settings.names(INCLUDED_PLATFORMS.key).map(|names| {
            let mut list: Vec<Platform> = names
                .iter()
                .filter_map(|name| Platform::parse_setting(name))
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
            included_platforms,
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
        if self
            .included_platforms
            .as_deref()
            .is_none_or(|platforms| platforms.is_empty())
        {
            missing.push(INCLUDED_PLATFORMS_RESEARCH_NAME.to_owned());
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
        if self
            .included_platforms
            .as_deref()
            .is_none_or(|platforms| platforms.is_empty())
        {
            missing.push(INCLUDED_PLATFORMS.key);
        }
        missing
    }

    /// True when every required scoping parameter is set and non-empty.
    pub fn decided(&self) -> bool {
        self.max_days_since_last_sync.is_some()
            && self
                .included_owner_types
                .as_deref()
                .is_some_and(|owners| !owners.is_empty())
            && self
                .included_platforms
                .as_deref()
                .is_some_and(|platforms| !platforms.is_empty())
    }
}

/// Classification of one managed device for disk encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneDiskEncryptionStanding)]
pub enum DiskEncryptionStanding {
    Encrypted,
    NotEncrypted,
    EncryptionUnknown,
    SyncStale,
    OwnerTypeUnknown,
    PlatformUnknown,
    NotDecided,
    OutOfScope,
}

impl DiskEncryptionStanding {
    pub fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Encrypted => Some(Outcome::Passed),
            Self::NotEncrypted => Some(Outcome::Failed),
            Self::EncryptionUnknown
            | Self::SyncStale
            | Self::OwnerTypeUnknown
            | Self::PlatformUnknown
            | Self::NotDecided => Some(Outcome::InsufficientEvidence),
            Self::OutOfScope => None,
        }
    }
}

/// Per-device disk encryption receipt entry carrying all fields required by IAN-221 (no recovery
/// keys).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDiskEncryptionDeviceResult)]
pub struct DiskEncryptionDeviceResult {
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
    pub is_encrypted: Option<bool>,
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    #[schema(required = true)]
    pub last_sync_date_time: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub managed_device_owner_type: Option<String>,
    pub standing: DiskEncryptionStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

/// Overall assessment of `microsoft-intune.disk-encryption`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneDiskEncryptionAssessment)]
pub struct DiskEncryptionAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub encrypted: u32,
    pub not_encrypted: u32,
    pub undecided: u32,
    pub devices: Vec<DiskEncryptionDeviceResult>,
}

fn evaluate_device(
    device: &ManagedDevice,
    parameters: &DiskEncryptionParameters,
    excluded: &BTreeSet<String>,
    observed_at: DateTime<Utc>,
) -> (DiskEncryptionStanding, String) {
    if excluded.contains(&device.id) {
        return (
            DiskEncryptionStanding::OutOfScope,
            "Excluded by operator device ID exclusion list.".to_owned(),
        );
    }
    if is_config_manager_agent(device.management_agent.as_deref()) {
        return (
            DiskEncryptionStanding::OutOfScope,
            "Out of scope: managed by Configuration Manager rather than standalone Intune."
                .to_owned(),
        );
    }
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
            DiskEncryptionStanding::OutOfScope,
            format!(
                "Out of scope: owner type '{}' is not in includedOwnerTypes.",
                owner.as_str()
            ),
        );
    }
    let platform = match classify_graph_os(device.operating_system.as_deref()) {
        GraphOs::Platform(platform) => Some(platform),
        GraphOs::OtherRecognized(label) => {
            return (
                DiskEncryptionStanding::OutOfScope,
                format!(
                    "Out of scope: non-included platform '{label}' is not in includedPlatforms."
                ),
            );
        }
        GraphOs::Unknown => None,
    };
    let included_platforms = parameters
        .included_platforms
        .as_deref()
        .filter(|platforms| !platforms.is_empty());
    if let (Some(platform), Some(included)) = (platform, included_platforms)
        && !included.contains(&platform)
    {
        return (
            DiskEncryptionStanding::OutOfScope,
            format!(
                "Out of scope: platform '{}' is not in includedPlatforms.",
                platform.as_str()
            ),
        );
    }
    let (Some(_), Some(_), Some(days)) = (
        included_owners,
        included_platforms,
        parameters.max_days_since_last_sync,
    ) else {
        return (
            DiskEncryptionStanding::NotDecided,
            "Not decided: a required operator parameter is not set.".to_owned(),
        );
    };
    if owner.is_none() {
        return (
            DiskEncryptionStanding::OwnerTypeUnknown,
            "Intune returned an empty or unrecognized managedDeviceOwnerType.".to_owned(),
        );
    }
    if platform.is_none() {
        return (
            DiskEncryptionStanding::PlatformUnknown,
            "Intune returned an empty or unrecognized operatingSystem.".to_owned(),
        );
    }
    if device.last_sync_unparseable {
        return (
            DiskEncryptionStanding::SyncStale,
            "Intune returned an unparseable lastSyncDateTime, so encryption status cannot be trusted."
                .to_owned(),
        );
    }
    let Some(synced) = device.last_sync_date_time else {
        return (
            DiskEncryptionStanding::SyncStale,
            "Device has no lastSyncDateTime recorded in Intune.".to_owned(),
        );
    };
    if synced > observed_at {
        return (
            DiskEncryptionStanding::SyncStale,
            "Device lastSyncDateTime is in the future relative to the collection time.".to_owned(),
        );
    }
    if !is_within_window(synced, observed_at, days) {
        return (
            DiskEncryptionStanding::SyncStale,
            format!(
                "Device lastSyncDateTime ({}) is older than the {days}-day operator window.",
                format_when(Some(synced), "never")
            ),
        );
    }
    match device.is_encrypted {
        Some(true) => (
            DiskEncryptionStanding::Encrypted,
            "Device reports isEncrypted = true within the last-sync window.".to_owned(),
        ),
        Some(false) => (
            DiskEncryptionStanding::NotEncrypted,
            "Device reports isEncrypted = false within the last-sync window.".to_owned(),
        ),
        None => (
            DiskEncryptionStanding::EncryptionUnknown,
            "Intune returned isEncrypted = null, which is insufficient evidence.".to_owned(),
        ),
    }
}

/// Evaluates `microsoft-intune.disk-encryption` purely from `inputs` and `parameters`.
pub fn assess(
    inputs: &Snapshot,
    parameters: &DiskEncryptionParameters,
) -> DiskEncryptionAssessment {
    let mut coverage = Coverage::complete();
    if let Some(error) = inputs.managed_devices_error {
        coverage = coverage.and(!inputs.managed_devices.is_empty(), error.coverage_reason());
    }

    let excluded: BTreeSet<String> = normalized_ids(&parameters.excluded_device_ids)
        .into_iter()
        .collect();

    let mut devices: Vec<DiskEncryptionDeviceResult> = inputs
        .managed_devices
        .iter()
        .map(|device| {
            let (standing, reason) =
                evaluate_device(device, parameters, &excluded, inputs.observed_at);
            DiskEncryptionDeviceResult {
                id: device.id.clone(),
                device_name: device.device_name.clone(),
                serial_number: device.serial_number.clone(),
                operating_system: device.operating_system.clone(),
                os_version: device.os_version.clone(),
                is_encrypted: device.is_encrypted,
                user_principal_name: device.user_principal_name.clone(),
                last_sync_date_time: device.last_sync_date_time,
                managed_device_owner_type: device.managed_device_owner_type.clone(),
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    devices.sort_by(|a, b| (&a.serial_number, &a.id).cmp(&(&b.serial_number, &b.id)));

    let mut encrypted: u32 = 0;
    let mut not_encrypted: u32 = 0;
    let mut undecided: u32 = 0;
    let mut overflow = false;
    for device in &devices {
        let ok = match device.standing {
            DiskEncryptionStanding::Encrypted => checked_increment(&mut encrypted),
            DiskEncryptionStanding::NotEncrypted => checked_increment(&mut not_encrypted),
            DiskEncryptionStanding::OutOfScope => true,
            _ => checked_increment(&mut undecided),
        };
        if !ok {
            overflow = true;
        }
    }
    let in_scope = encrypted
        .checked_add(not_encrypted)
        .and_then(|sum| sum.checked_add(undecided));
    if in_scope.is_none() {
        overflow = true;
    }
    let in_scope = in_scope.unwrap_or(u32::MAX);

    let missing_parameters = parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Device count overflowed while evaluating disk encryption.".to_owned(),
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
    } else if not_encrypted > 0 {
        (
            Outcome::Failed,
            format!(
                "{not_encrypted} of {in_scope} managed devices in scope report isEncrypted = false."
            ),
        )
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Microsoft Graph managedDevices listing did not complete in full.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed devices in scope have null encryption state, stale sync, or unknown metadata."
            ),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No managed devices matched the configured platforms and owner types in scope."
                .to_owned(),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {encrypted} managed devices in scope report disk encryption enabled within the last-sync window."
            ),
        )
    };

    DiskEncryptionAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        encrypted,
        not_encrypted,
        undecided,
        devices,
    }
}

/// Compact per-`(owner_type, platform)` bucket for offline portable replay within `MAX_BYTES`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DiskEncryptionBucket {
    owner_type: Option<OwnerType>,
    platform: Option<Platform>,
    encrypted: u32,
    oldest_encrypted_sync_at: Option<DateTime<Utc>>,
    not_encrypted: u32,
    newest_not_encrypted_sync_at: Option<DateTime<Utc>>,
    undecided: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DiskEncryptionJudged {
    excluded_device_ids: Vec<String>,
    buckets: Vec<DiskEncryptionBucket>,
}

impl DiskEncryptionJudged {
    fn from_inputs(inputs: &Snapshot, parameters: &DiskEncryptionParameters) -> Self {
        let excluded_device_ids = normalized_ids(&parameters.excluded_device_ids);
        let excluded_set: BTreeSet<&str> = excluded_device_ids.iter().map(String::as_str).collect();
        let mut by_key: BTreeMap<(Option<OwnerType>, Option<Platform>), DiskEncryptionBucket> =
            BTreeMap::new();

        for device in &inputs.managed_devices {
            if excluded_set.contains(device.id.as_str())
                || is_config_manager_agent(device.management_agent.as_deref())
            {
                continue;
            }
            let owner_type = device
                .managed_device_owner_type
                .as_deref()
                .and_then(OwnerType::parse);
            let platform = match classify_graph_os(device.operating_system.as_deref()) {
                GraphOs::Platform(platform) => Some(platform),
                GraphOs::OtherRecognized(_) => continue,
                GraphOs::Unknown => None,
            };
            let bucket =
                by_key
                    .entry((owner_type, platform))
                    .or_insert_with(|| DiskEncryptionBucket {
                        owner_type,
                        platform,
                        ..Default::default()
                    });
            if owner_type.is_none()
                || platform.is_none()
                || device.last_sync_unparseable
                || device.last_sync_date_time.is_none()
                || device
                    .last_sync_date_time
                    .is_some_and(|synced| synced > inputs.observed_at)
            {
                let _ = checked_increment(&mut bucket.undecided);
                continue;
            }
            let synced = device.last_sync_date_time.expect("checked above");
            match device.is_encrypted {
                Some(true) => {
                    let _ = checked_increment(&mut bucket.encrypted);
                    bucket.oldest_encrypted_sync_at = Some(
                        bucket
                            .oldest_encrypted_sync_at
                            .map_or(synced, |oldest| oldest.min(synced)),
                    );
                }
                Some(false) => {
                    let _ = checked_increment(&mut bucket.not_encrypted);
                    bucket.newest_not_encrypted_sync_at = Some(
                        bucket
                            .newest_not_encrypted_sync_at
                            .map_or(synced, |newest| newest.max(synced)),
                    );
                }
                None => {
                    let _ = checked_increment(&mut bucket.undecided);
                }
            }
        }

        Self {
            excluded_device_ids,
            buckets: by_key.into_values().collect(),
        }
    }

    fn consistent(&self, expected_excluded: &[String], finished_at: DateTime<Utc>) -> bool {
        if self.excluded_device_ids != expected_excluded {
            return false;
        }
        let mut seen_keys = BTreeSet::new();
        let mut total: Option<u32> = Some(0);
        for bucket in &self.buckets {
            if !seen_keys.insert((bucket.owner_type, bucket.platform)) {
                return false;
            }
            if (bucket.encrypted > 0) != bucket.oldest_encrypted_sync_at.is_some()
                || (bucket.not_encrypted > 0) != bucket.newest_not_encrypted_sync_at.is_some()
                || (bucket.encrypted == 0 && bucket.not_encrypted == 0 && bucket.undecided == 0)
            {
                return false;
            }
            if bucket
                .oldest_encrypted_sync_at
                .is_some_and(|ts| ts > finished_at)
                || bucket
                    .newest_not_encrypted_sync_at
                    .is_some_and(|ts| ts > finished_at)
            {
                return false;
            }
            if (bucket.owner_type.is_none() || bucket.platform.is_none())
                && (bucket.encrypted > 0 || bucket.not_encrypted > 0)
            {
                return false;
            }
            total = total
                .and_then(|sum| sum.checked_add(bucket.encrypted))
                .and_then(|sum| sum.checked_add(bucket.not_encrypted))
                .and_then(|sum| sum.checked_add(bucket.undecided));
        }
        total.is_some()
    }

    fn outcome(
        &self,
        parameters: &DiskEncryptionParameters,
        finished_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let (Some(owners), Some(platforms), Some(days)) = (
            parameters
                .included_owner_types
                .as_deref()
                .filter(|owners| !owners.is_empty()),
            parameters
                .included_platforms
                .as_deref()
                .filter(|platforms| !platforms.is_empty()),
            parameters.max_days_since_last_sync,
        ) else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let mut has_in_scope = false;
        let mut has_undecided = false;
        let mut has_not_encrypted = false;
        for bucket in &self.buckets {
            if let Some(owner) = bucket.owner_type
                && !owners.contains(&owner)
            {
                continue;
            }
            if let Some(platform) = bucket.platform
                && !platforms.contains(&platform)
            {
                continue;
            }
            has_in_scope = true;
            if bucket.owner_type.is_none() || bucket.platform.is_none() || bucket.undecided > 0 {
                has_undecided = true;
            }
            if let Some(newest) = bucket.newest_not_encrypted_sync_at {
                if finished_at - newest <= window {
                    has_not_encrypted = true;
                } else {
                    has_undecided = true;
                }
            }
            if let Some(oldest) = bucket.oldest_encrypted_sync_at
                && finished_at - oldest > window
            {
                has_undecided = true;
            }
        }
        Some(if has_not_encrypted {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_disk_encryption(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged
        .settings
        .conforms(DISK_ENCRYPTION_PARAMETERS.parameters)
    {
        return None;
    }
    let parameters = DiskEncryptionParameters::from_settings(&judged.settings);
    let expected_excluded = normalized_ids(&parameters.excluded_device_ids);
    let inputs = serde_json::from_value::<DiskEncryptionJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&expected_excluded, judged.finished_at))?;
    inputs.outcome(&parameters, judged.finished_at)
}

fn device_observation(
    device: &DiskEncryptionDeviceResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let label = device
        .device_name
        .as_deref()
        .or(device.serial_number.as_deref())
        .unwrap_or(&device.id);
    Observation {
        key: format!("device-{}", device.id),
        label: format!("Device {label}"),
        detail: format!(
            "ID {}; serial {}; OS {} {}; owner {}; user {}; isEncrypted {}; last sync {}. {}",
            device.id,
            device.serial_number.as_deref().unwrap_or("unknown"),
            device.operating_system.as_deref().unwrap_or("unknown"),
            device.os_version.as_deref().unwrap_or("unknown"),
            device
                .managed_device_owner_type
                .as_deref()
                .unwrap_or("unknown"),
            device.user_principal_name.as_deref().unwrap_or("unknown"),
            device
                .is_encrypted
                .map_or("null", |value| if value { "true" } else { "false" }),
            format_when(device.last_sync_date_time, "never"),
            device.reason,
        ),
        source: format!("{SOURCE}, managedDevice {}", device.id),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for `microsoft-intune.disk-encryption`.
pub fn result(
    workspace: &str,
    inputs: &Snapshot,
    assessment: &DiskEncryptionAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let parameters = DiskEncryptionParameters::from_settings(settings);
    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Disk encryption summary".to_owned(),
        detail: format!(
            "{} of {} managed devices in scope encrypted; {} not encrypted, {} undecided. {}",
            assessment.encrypted,
            assessment.in_scope,
            assessment.not_encrypted,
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
    for name in &assessment.missing_parameters {
        facts.push(missing_parameter_observation(name, finished_at));
    }

    let judged = serde_json::to_value(DiskEncryptionJudged::from_inputs(inputs, &parameters))
        .unwrap_or_default();
    let blocking_settings = parameters.missing_keys();
    let mut listed: Vec<&DiskEncryptionDeviceResult> = assessment
        .devices
        .iter()
        .filter(|device| device.standing != DiskEncryptionStanding::OutOfScope)
        .collect();
    listed.sort_by_key(|device| match device.standing {
        DiskEncryptionStanding::NotEncrypted => 0,
        DiskEncryptionStanding::Encrypted => 2,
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
                    "{} more devices in scope are counted above and kept in the run receipt.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: DISK_ENCRYPTION,
                target: Target {
                    id: inputs.tenant_id.clone(),
                    name: format!("Microsoft Intune tenant {}", inputs.tenant_id),
                },
                run: CollectionRun {
                    requested_scope: vec!["managedDevices".to_owned()],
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
                "Disk encryption of {} Intune managed devices in scope.",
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
