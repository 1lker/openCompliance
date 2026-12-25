//! Read-only Microsoft Graph v1.0 collection for Microsoft Intune.
//!
//! Uses `open_compliance_connectors::microsoft_graph` for host-isolated GETs, HTTP 429 retry
//! handling, run deadlines, HTTP `204 No Content` decoding, and `@odata.nextLink` pagination.
//! Every call is a read-only GET against Microsoft Graph v1.0 (never Graph beta, never writes, and
//! never requests BitLocker or FileVault recovery keys).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_connectors::microsoft_graph::{
    Fetch, GRAPH, SourceError as GraphError, list_all_until,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;

use super::constants::{
    CONFIGURATION_READ, ComplianceState, GraphOs, MANAGED_DEVICES_READ, OwnerType, Platform,
    PostureSetting, classify_graph_os, compliance_state, is_config_manager_agent, posture_setting,
    valid_intune_id,
};
use crate::connector_contract::CoverageReason;

/// Why a Microsoft Graph v1.0 read for Intune did not finish.
///
/// Strictly separates expired/invalid credentials (HTTP 401), missing permissions (HTTP 403),
/// Microsoft Graph throttling (HTTP 429), failed/truncated pages, and transient source errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    /// Microsoft Graph returned HTTP 401 or an expired/invalid token error code, or Entra refused
    /// the app credential. Distinct from a missing permission.
    ExpiredCredential,
    /// Microsoft Graph returned HTTP 403 for a missing application permission or missing Intune
    /// licence. The permission needed for the refused endpoint is named separately.
    MissingPermission,
    /// Microsoft Graph returned HTTP 429 Too Many Requests.
    RateLimited,
    /// A collection listing failed on a later page after earlier pages were read, or returned an
    /// invalid/repeated `@odata.nextLink`.
    FailedPage,
    /// Microsoft Graph could not be reached, returned a 5xx status, or answered with malformed
    /// JSON.
    Unavailable,
    /// Microsoft Graph returned a response body larger than the deployment allows.
    ResponseTooLarge,
    /// The collection run reached its lease deadline before finishing this endpoint or device read.
    DeadlineExceeded,
}

impl SourceError {
    pub fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::MissingPermission => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::FailedPage => CoverageReason::PaginationGap,
            Self::ExpiredCredential => CoverageReason::CredentialRefused,
            Self::Unavailable | Self::ResponseTooLarge | Self::DeadlineExceeded => {
                CoverageReason::SourceUnavailable
            }
        }
    }

    /// Maps an Entra Graph client error into Intune's classified error, treating a mid-listing
    /// transport error (when earlier pages already returned items) as a failed page.
    pub fn from_graph(error: GraphError, partial_listing: bool) -> Self {
        match error {
            GraphError::Refused | GraphError::NoPrivilegedIdentityManagement => {
                Self::MissingPermission
            }
            GraphError::Unauthorized | GraphError::NoToken => Self::ExpiredCredential,
            GraphError::RateLimited => Self::RateLimited,
            GraphError::PaginationGap => Self::FailedPage,
            GraphError::ResponseTooLarge => Self::ResponseTooLarge,
            GraphError::Unavailable | GraphError::NotFound => {
                if partial_listing {
                    Self::FailedPage
                } else {
                    Self::Unavailable
                }
            }
        }
    }
}

/// One Microsoft Intune managed device from `GET /v1.0/deviceManagement/managedDevices`.
///
/// Holds only the evidence fields required by IAN-221; never holds BitLocker or FileVault
/// recovery keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedDevice {
    pub id: String,
    pub device_name: Option<String>,
    pub serial_number: Option<String>,
    #[serde(default)]
    pub azure_ad_device_id: Option<String>,
    pub operating_system: Option<String>,
    pub os_version: Option<String>,
    pub is_encrypted: Option<bool>,
    pub user_principal_name: Option<String>,
    pub last_sync_date_time: Option<DateTime<Utc>>,
    /// True when Graph returned a non-null `lastSyncDateTime` value that could not be parsed as
    /// RFC 3339, so the device stays undecided rather than passing.
    pub last_sync_unparseable: bool,
    pub managed_device_owner_type: Option<String>,
    pub management_agent: Option<String>,
}

/// One Microsoft Intune device compliance policy from
/// `GET /v1.0/deviceManagement/deviceCompliancePolicies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompliancePolicy {
    pub id: String,
    pub display_name: Option<String>,
    pub odata_type: Option<String>,
}

/// One per-device status record from
/// `GET /v1.0/deviceManagement/deviceCompliancePolicies/{id}/deviceStatuses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDeviceStatus {
    pub id: String,
    pub device_id: Option<String>,
    pub device_display_name: Option<String>,
    pub user_principal_name: Option<String>,
    pub status: Option<String>,
    pub last_reported_date_time: Option<DateTime<Utc>>,
    pub last_reported_unparseable: bool,
}

/// One per-setting summary record from
/// `GET /v1.0/deviceManagement/deviceCompliancePolicies/{id}/deviceSettingStateSummaries`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingStateSummary {
    pub id: String,
    pub setting_name: Option<String>,
    pub compliant_device_count: u32,
    pub non_compliant_device_count: u32,
    pub error_device_count: u32,
    pub conflict_device_count: u32,
    pub unknown_device_count: u32,
    pub not_applicable_device_count: u32,
}

/// Collected per-policy status and setting summary data for one operator-selected policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectedPolicyEvidence {
    pub policy_id: String,
    pub display_name: Option<String>,
    pub odata_type: Option<String>,
    pub device_statuses: Vec<PolicyDeviceStatus>,
    pub device_statuses_error: Option<SourceError>,
    pub setting_summaries: Vec<SettingStateSummary>,
    pub setting_summaries_error: Option<SourceError>,
}

/// Microsoft Defender protection state from
/// `GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowsProtectionState {
    pub device_id: String,
    pub malware_protection_enabled: Option<bool>,
    pub real_time_protection_enabled: Option<bool>,
    pub tamper_protection_enabled: Option<bool>,
    pub signature_update_overdue: Option<bool>,
    pub quick_scan_overdue: Option<bool>,
    pub product_status: Option<String>,
    pub signature_version: Option<String>,
    pub last_reported_date_time: Option<DateTime<Utc>>,
    pub last_reported_unparseable: bool,
}

/// What Intune's compliance policies say about three security settings of one device; null where no
/// policy that reaches the device asks for the setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComplianceSettings {
    pub screen_lock: Option<bool>,
    pub firewall: Option<bool>,
    pub antivirus: Option<bool>,
    /// `antivirus` is null because a policy's answer could not be read or decided, not because no
    /// policy asks for it. The Defender check alone may then not say that the setting is met.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub antivirus_unknown: bool,
}

/// Everything one Microsoft Intune run read from Microsoft Graph v1.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub tenant_id: String,
    pub observed_at: DateTime<Utc>,
    /// Application permissions that Microsoft Graph refused (HTTP 403), sorted and deduplicated.
    pub missing_permissions: Vec<String>,
    pub managed_devices: Vec<ManagedDevice>,
    pub managed_devices_error: Option<SourceError>,
    pub compliance_policies: Vec<CompliancePolicy>,
    pub compliance_policies_error: Option<SourceError>,
    /// Per-policy statuses and setting summaries read for each operator-selected policy ID.
    pub selected_policies: Vec<SelectedPolicyEvidence>,
    /// Protection state read for each in-scope Windows managed device (`None` when Graph returned
    /// HTTP 204 No Content, HTTP 404 Not Found, or an empty protection state body).
    pub protection_states: BTreeMap<String, Option<WindowsProtectionState>>,
    /// Per-device read errors recorded when `GET /managedDevices/{id}/windowsProtectionState`
    /// failed or was skipped after the run deadline expired or the loop stopped early on an
    /// expired credential, missing permission, or rate limit.
    #[serde(default)]
    pub protection_state_errors: BTreeMap<String, SourceError>,
    pub protection_states_error: Option<SourceError>,
    /// By lowercase managed device ID. No test judges these; the device register shows them. Empty
    /// when they could not be read and in receipts recorded before they were read.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub compliance_settings: BTreeMap<String, ComplianceSettings>,
}

/// Scope and policy selection controlling which Intune endpoints and per-device reads a run makes.
#[derive(Clone, Debug, Default)]
pub struct CollectScope {
    pub selected_policy_ids: Vec<String>,
    pub defender_included_owner_types: Option<Vec<OwnerType>>,
    pub defender_excluded_device_ids: Vec<String>,
    pub tamper_included_owner_types: Option<Vec<OwnerType>>,
    pub tamper_excluded_device_ids: Vec<String>,
}

impl CollectScope {
    fn in_rule_scope(
        device: &ManagedDevice,
        owner: OwnerType,
        included_owners: Option<&[OwnerType]>,
        excluded_ids: &BTreeSet<String>,
    ) -> bool {
        if excluded_ids.contains(&device.id) {
            return false;
        }
        included_owners.is_some_and(|owners| !owners.is_empty() && owners.contains(&owner))
    }

    fn should_read_protection_state(
        &self,
        device: &ManagedDevice,
        defender_excluded_ids: &BTreeSet<String>,
        tamper_excluded_ids: &BTreeSet<String>,
    ) -> bool {
        if is_config_manager_agent(device.management_agent.as_deref()) {
            return false;
        }
        if classify_graph_os(device.operating_system.as_deref())
            != GraphOs::Platform(Platform::Windows)
        {
            return false;
        }
        let Some(owner) = device
            .managed_device_owner_type
            .as_deref()
            .and_then(OwnerType::parse)
        else {
            return false;
        };
        Self::in_rule_scope(
            device,
            owner,
            self.defender_included_owner_types.as_deref(),
            defender_excluded_ids,
        ) || Self::in_rule_scope(
            device,
            owner,
            self.tamper_included_owner_types.as_deref(),
            tamper_excluded_ids,
        )
    }
}

pub fn managed_devices_url() -> String {
    format!(
        "{GRAPH}/deviceManagement/managedDevices?$select=id,deviceName,serialNumber,azureADDeviceId,operatingSystem,osVersion,isEncrypted,userPrincipalName,lastSyncDateTime,managedDeviceOwnerType,managementAgent"
    )
}

pub(crate) fn compliance_policies_url() -> String {
    format!("{GRAPH}/deviceManagement/deviceCompliancePolicies")
}

pub(crate) fn policy_device_statuses_url(policy_id: &str) -> String {
    format!("{GRAPH}/deviceManagement/deviceCompliancePolicies/{policy_id}/deviceStatuses")
}

pub(crate) fn policy_setting_summaries_url(policy_id: &str) -> String {
    format!(
        "{GRAPH}/deviceManagement/deviceCompliancePolicies/{policy_id}/deviceSettingStateSummaries"
    )
}

pub(crate) fn windows_protection_state_url(device_id: &str) -> String {
    format!("{GRAPH}/deviceManagement/managedDevices/{device_id}/windowsProtectionState")
}

pub(crate) fn setting_summaries_url() -> String {
    format!("{GRAPH}/deviceManagement/deviceCompliancePolicySettingStateSummaries")
}

pub(crate) fn setting_device_states_url(summary_id: &str) -> String {
    format!(
        "{GRAPH}/deviceManagement/deviceCompliancePolicySettingStateSummaries/{summary_id}/deviceComplianceSettingStates"
    )
}

/// A setting summary's ID as one path segment. Intune names it after the setting
/// (`Windows10CompliancePolicy.ActiveFirewallRequired`), so it may hold dots.
fn valid_summary_id(value: &str) -> bool {
    value.contains(|character: char| character != '.') && valid_intune_id(&value.replace('.', "-"))
}

/// The most of the time left that reading the settings of the device register may take, as one part
/// in this many, so that the reads the tests need come through.
const SETTINGS_TIME_SHARE: u32 = 4;

/// What the rows of one setting say about one device, which has a row per user.
#[derive(Default)]
struct SettingRows {
    met: bool,
    unmet: bool,
    undecided: bool,
}

impl SettingRows {
    /// Not met as soon as one row says so. Met only when every row was read and none is undecided.
    fn verdict(&self, complete: bool) -> Option<bool> {
        if self.unmet {
            Some(false)
        } else {
            (self.met && !self.undecided && complete).then_some(true)
        }
    }
}

/// What each device's compliance policies say about its screen lock, firewall and antivirus, one
/// listing per setting over every device. A listing that stopped early can still show that a setting
/// is not met, never that it is. A failed read changes neither the connection's health nor a test,
/// because only the device register shows these. Also returns whether every antivirus row was read.
async fn compliance_settings(
    fetch: &impl Fetch,
    deadline: Instant,
) -> (BTreeMap<String, ComplianceSettings>, bool) {
    let mut devices: BTreeMap<String, ComplianceSettings> = BTreeMap::new();
    let summaries = list_all_until(fetch, setting_summaries_url(), deadline).await;
    let every_setting = summaries.gap.is_none() && !summaries.deadline_exceeded;
    let mut rows: BTreeMap<(PostureSetting, String), SettingRows> = BTreeMap::new();
    let mut partly_read: BTreeSet<PostureSetting> = BTreeSet::new();
    for summary in summaries.items {
        let Some(setting) = text(&summary, "setting").and_then(|name| posture_setting(&name))
        else {
            continue;
        };
        let Some(id) = text(&summary, "id").filter(|id| valid_summary_id(id)) else {
            partly_read.insert(setting);
            continue;
        };
        let states = list_all_until(fetch, setting_device_states_url(&id), deadline).await;
        if states.gap.is_some() || states.deadline_exceeded {
            partly_read.insert(setting);
        }
        for row in states.items {
            let (Some(device), Some(state)) = (text(&row, "deviceId"), text(&row, "state")) else {
                partly_read.insert(setting);
                continue;
            };
            let device = rows
                .entry((setting, device.to_ascii_lowercase()))
                .or_default();
            match compliance_state(&state) {
                ComplianceState::Met => device.met = true,
                ComplianceState::NotMet => device.unmet = true,
                ComplianceState::Undecided => device.undecided = true,
                ComplianceState::NotAsked => {}
            }
        }
    }
    for ((setting, device), rows) in rows {
        let verdict = rows.verdict(every_setting && !partly_read.contains(&setting));
        let entry = devices.entry(device).or_default();
        match setting {
            PostureSetting::ScreenLock => entry.screen_lock = verdict,
            PostureSetting::Firewall => entry.firewall = verdict,
            PostureSetting::Antivirus => {
                entry.antivirus = verdict;
                entry.antivirus_unknown = verdict.is_none() && (rows.met || rows.undecided);
            }
        }
    }
    let antivirus_read = every_setting && !partly_read.contains(&PostureSetting::Antivirus);
    (devices, antivirus_read)
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
}

fn parse_optional_timestamp(value: Option<&Value>) -> (Option<DateTime<Utc>>, bool) {
    match value {
        None | Some(Value::Null) => (None, false),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                (None, true)
            } else {
                match DateTime::parse_from_rfc3339(trimmed) {
                    Ok(timestamp) => (Some(timestamp.with_timezone(&Utc)), false),
                    Err(_) => (None, true),
                }
            }
        }
        Some(_) => (None, true),
    }
}

fn parse_optional_bool(value: Option<&Value>) -> Option<bool> {
    value.and_then(Value::as_bool)
}

/// Preserves `windowsProtectionState.productStatus` from either a JSON string (flag names or
/// decimal bitmask) or a raw JSON number, while keeping unexpected non-null JSON values or empty
/// strings as `Some(...)` so rule evaluation fails closed rather than treating them as absent.
fn parse_product_status_field(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(raw.trim().to_owned()),
        Some(Value::Number(number)) => Some(number.to_string()),
        Some(other) => Some(other.to_string()),
    }
}

fn parse_u32(value: Option<&Value>) -> Result<u32, SourceError> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|count| u32::try_from(count).ok())
            .ok_or(SourceError::Unavailable),
        Some(_) => Err(SourceError::Unavailable),
    }
}

fn parse_managed_devices(items: &[Value]) -> Result<Vec<ManagedDevice>, SourceError> {
    let mut by_id = BTreeMap::new();
    for item in items {
        let id = text(item, "id")
            .map(|id| id.to_ascii_lowercase())
            .filter(|id| valid_intune_id(id))
            .ok_or(SourceError::Unavailable)?;
        let (last_sync_date_time, last_sync_unparseable) =
            parse_optional_timestamp(item.get("lastSyncDateTime"));
        by_id.insert(
            id.clone(),
            ManagedDevice {
                id,
                device_name: text(item, "deviceName"),
                serial_number: text(item, "serialNumber"),
                azure_ad_device_id: text(item, "azureADDeviceId"),
                operating_system: text(item, "operatingSystem"),
                os_version: text(item, "osVersion"),
                is_encrypted: parse_optional_bool(item.get("isEncrypted")),
                user_principal_name: text(item, "userPrincipalName"),
                last_sync_date_time,
                last_sync_unparseable,
                managed_device_owner_type: text(item, "managedDeviceOwnerType"),
                management_agent: text(item, "managementAgent"),
            },
        );
    }
    Ok(by_id.into_values().collect())
}

fn parse_compliance_policies(items: &[Value]) -> Result<Vec<CompliancePolicy>, SourceError> {
    let mut by_id = BTreeMap::new();
    for item in items {
        let id = text(item, "id")
            .map(|id| id.to_ascii_lowercase())
            .filter(|id| valid_intune_id(id))
            .ok_or(SourceError::Unavailable)?;
        by_id.insert(
            id.clone(),
            CompliancePolicy {
                id,
                display_name: text(item, "displayName"),
                odata_type: text(item, "@odata.type"),
            },
        );
    }
    Ok(by_id.into_values().collect())
}

fn parse_policy_device_statuses(items: &[Value]) -> Result<Vec<PolicyDeviceStatus>, SourceError> {
    let mut by_id = BTreeMap::new();
    for item in items {
        let id = text(item, "id")
            .map(|id| id.to_ascii_lowercase())
            .ok_or(SourceError::Unavailable)?;
        let device_id = text(item, "deviceId")
            .or_else(|| text(item, "managedDeviceId"))
            .map(|value| value.to_ascii_lowercase());
        let (last_reported_date_time, last_reported_unparseable) =
            parse_optional_timestamp(item.get("lastReportedDateTime"));
        by_id.insert(
            id.clone(),
            PolicyDeviceStatus {
                id,
                device_id,
                device_display_name: text(item, "deviceDisplayName"),
                user_principal_name: text(item, "userPrincipalName"),
                status: text(item, "status"),
                last_reported_date_time,
                last_reported_unparseable,
            },
        );
    }
    Ok(by_id.into_values().collect())
}

fn parse_setting_summaries(items: &[Value]) -> Result<Vec<SettingStateSummary>, SourceError> {
    let mut by_id = BTreeMap::new();
    for item in items {
        let id = text(item, "id")
            .map(|id| id.to_ascii_lowercase())
            .ok_or(SourceError::Unavailable)?;
        by_id.insert(
            id.clone(),
            SettingStateSummary {
                id,
                setting_name: text(item, "settingName"),
                compliant_device_count: parse_u32(item.get("compliantDeviceCount"))?,
                non_compliant_device_count: parse_u32(item.get("nonCompliantDeviceCount"))?,
                error_device_count: parse_u32(item.get("errorDeviceCount"))?,
                conflict_device_count: parse_u32(item.get("conflictDeviceCount"))?,
                unknown_device_count: parse_u32(item.get("unknownDeviceCount"))?,
                not_applicable_device_count: parse_u32(item.get("notApplicableDeviceCount"))?,
            },
        );
    }
    Ok(by_id.into_values().collect())
}

pub(crate) fn parse_windows_protection_state(
    device_id: &str,
    body: &Value,
) -> Result<Option<WindowsProtectionState>, SourceError> {
    if !body.is_object() {
        return Err(SourceError::Unavailable);
    }
    let has_any = [
        "malwareProtectionEnabled",
        "realTimeProtectionEnabled",
        "tamperProtectionEnabled",
        "signatureUpdateOverdue",
        "quickScanOverdue",
        "productStatus",
        "signatureVersion",
        "lastReportedDateTime",
    ]
    .iter()
    .any(|field| body.get(field).is_some_and(|value| !value.is_null()));
    if !has_any {
        return Ok(None);
    }
    let (last_reported_date_time, last_reported_unparseable) =
        parse_optional_timestamp(body.get("lastReportedDateTime"));
    Ok(Some(WindowsProtectionState {
        device_id: device_id.to_owned(),
        malware_protection_enabled: parse_optional_bool(body.get("malwareProtectionEnabled")),
        real_time_protection_enabled: parse_optional_bool(body.get("realTimeProtectionEnabled")),
        tamper_protection_enabled: parse_optional_bool(body.get("tamperProtectionEnabled")),
        signature_update_overdue: parse_optional_bool(body.get("signatureUpdateOverdue")),
        quick_scan_overdue: parse_optional_bool(body.get("quickScanOverdue")),
        product_status: parse_product_status_field(body.get("productStatus")),
        signature_version: text(body, "signatureVersion"),
        last_reported_date_time,
        last_reported_unparseable,
    }))
}

fn record_missing_permission(
    missing: &mut BTreeSet<String>,
    error: Option<SourceError>,
    permission: &str,
) {
    if error == Some(SourceError::MissingPermission) {
        missing.insert(permission.to_owned());
    }
}

/// Reads managed devices, compliance policies, per-device policy statuses for selected policies,
/// and `windowsProtectionState` for each in-scope Windows managed computer over Microsoft Graph
/// v1.0, stopping cleanly when `deadline` is reached.
pub async fn snapshot(
    fetch: &impl Fetch,
    tenant_id: &str,
    scope: &CollectScope,
    deadline: Instant,
) -> Snapshot {
    let mut missing_permissions = BTreeSet::new();
    let mut deadline_hit = Instant::now() >= deadline;

    let (managed_devices, managed_devices_error) = if deadline_hit {
        (Vec::new(), Some(SourceError::DeadlineExceeded))
    } else {
        let devices_listing = list_all_until(fetch, managed_devices_url(), deadline).await;
        if devices_listing.deadline_exceeded {
            deadline_hit = true;
        }
        let partial_devices = !devices_listing.items.is_empty();
        match (
            devices_listing.deadline_exceeded,
            devices_listing.gap,
            parse_managed_devices(&devices_listing.items),
        ) {
            (true, _, Ok(devices)) => (devices, Some(SourceError::DeadlineExceeded)),
            (true, _, Err(_)) => (Vec::new(), Some(SourceError::DeadlineExceeded)),
            (false, None, Ok(devices)) => (devices, None),
            (false, None, Err(error)) => (Vec::new(), Some(error)),
            (false, Some(gap), Ok(devices)) => {
                (devices, Some(SourceError::from_graph(gap, partial_devices)))
            }
            (false, Some(gap), Err(_)) => (
                Vec::new(),
                Some(SourceError::from_graph(gap, partial_devices)),
            ),
        }
    };
    record_missing_permission(
        &mut missing_permissions,
        managed_devices_error,
        MANAGED_DEVICES_READ,
    );

    if Instant::now() >= deadline {
        deadline_hit = true;
    }
    let (compliance_policies, compliance_policies_error) = if deadline_hit {
        (Vec::new(), Some(SourceError::DeadlineExceeded))
    } else {
        let policies_listing = list_all_until(fetch, compliance_policies_url(), deadline).await;
        if policies_listing.deadline_exceeded {
            deadline_hit = true;
        }
        let partial_policies = !policies_listing.items.is_empty();
        match (
            policies_listing.deadline_exceeded,
            policies_listing.gap,
            parse_compliance_policies(&policies_listing.items),
        ) {
            (true, _, Ok(policies)) => (policies, Some(SourceError::DeadlineExceeded)),
            (true, _, Err(_)) => (Vec::new(), Some(SourceError::DeadlineExceeded)),
            (false, None, Ok(policies)) => (policies, None),
            (false, None, Err(error)) => (Vec::new(), Some(error)),
            (false, Some(gap), Ok(policies)) => (
                policies,
                Some(SourceError::from_graph(gap, partial_policies)),
            ),
            (false, Some(gap), Err(_)) => (
                Vec::new(),
                Some(SourceError::from_graph(gap, partial_policies)),
            ),
        }
    };
    record_missing_permission(
        &mut missing_permissions,
        compliance_policies_error,
        CONFIGURATION_READ,
    );

    let policy_by_id: BTreeMap<&str, &CompliancePolicy> = compliance_policies
        .iter()
        .map(|policy| (policy.id.as_str(), policy))
        .collect();
    let normalized_selected: BTreeSet<String> = scope
        .selected_policy_ids
        .iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .filter(|id| valid_intune_id(id))
        .collect();

    let mut selected_policies = Vec::new();
    if !matches!(
        compliance_policies_error,
        Some(SourceError::MissingPermission | SourceError::ExpiredCredential)
    ) {
        for policy_id in &normalized_selected {
            let Some(policy) = policy_by_id.get(policy_id.as_str()) else {
                continue;
            };
            if deadline_hit || Instant::now() >= deadline {
                deadline_hit = true;
                selected_policies.push(SelectedPolicyEvidence {
                    policy_id: policy.id.clone(),
                    display_name: policy.display_name.clone(),
                    odata_type: policy.odata_type.clone(),
                    device_statuses: Vec::new(),
                    device_statuses_error: Some(SourceError::DeadlineExceeded),
                    setting_summaries: Vec::new(),
                    setting_summaries_error: Some(SourceError::DeadlineExceeded),
                });
                continue;
            }
            let statuses_listing =
                list_all_until(fetch, policy_device_statuses_url(policy_id), deadline).await;
            if statuses_listing.deadline_exceeded {
                deadline_hit = true;
            }
            let partial_statuses = !statuses_listing.items.is_empty();
            let (device_statuses, device_statuses_error) = match (
                statuses_listing.deadline_exceeded,
                statuses_listing.gap,
                parse_policy_device_statuses(&statuses_listing.items),
            ) {
                (true, _, Ok(statuses)) => (statuses, Some(SourceError::DeadlineExceeded)),
                (true, _, Err(_)) => (Vec::new(), Some(SourceError::DeadlineExceeded)),
                (false, None, Ok(statuses)) => (statuses, None),
                (false, None, Err(error)) => (Vec::new(), Some(error)),
                (false, Some(gap), Ok(statuses)) => (
                    statuses,
                    Some(SourceError::from_graph(gap, partial_statuses)),
                ),
                (false, Some(gap), Err(_)) => (
                    Vec::new(),
                    Some(SourceError::from_graph(gap, partial_statuses)),
                ),
            };
            record_missing_permission(
                &mut missing_permissions,
                device_statuses_error,
                CONFIGURATION_READ,
            );

            let (setting_summaries, setting_summaries_error) = if deadline_hit
                || Instant::now() >= deadline
            {
                deadline_hit = true;
                (Vec::new(), Some(SourceError::DeadlineExceeded))
            } else {
                let summaries_listing =
                    list_all_until(fetch, policy_setting_summaries_url(policy_id), deadline).await;
                if summaries_listing.deadline_exceeded {
                    deadline_hit = true;
                }
                let partial_summaries = !summaries_listing.items.is_empty();
                match (
                    summaries_listing.deadline_exceeded,
                    summaries_listing.gap,
                    parse_setting_summaries(&summaries_listing.items),
                ) {
                    (true, _, Ok(summaries)) => (summaries, Some(SourceError::DeadlineExceeded)),
                    (true, _, Err(_)) => (Vec::new(), Some(SourceError::DeadlineExceeded)),
                    (false, None, Ok(summaries)) => (summaries, None),
                    (false, None, Err(error)) => (Vec::new(), Some(error)),
                    (false, Some(GraphError::NotFound), _) => (Vec::new(), None),
                    (false, Some(gap), Ok(summaries)) => (
                        summaries,
                        Some(SourceError::from_graph(gap, partial_summaries)),
                    ),
                    (false, Some(gap), Err(_)) => (
                        Vec::new(),
                        Some(SourceError::from_graph(gap, partial_summaries)),
                    ),
                }
            };
            record_missing_permission(
                &mut missing_permissions,
                setting_summaries_error,
                CONFIGURATION_READ,
            );

            selected_policies.push(SelectedPolicyEvidence {
                policy_id: policy.id.clone(),
                display_name: policy.display_name.clone(),
                odata_type: policy.odata_type.clone(),
                device_statuses,
                device_statuses_error,
                setting_summaries,
                setting_summaries_error,
            });
        }
    }

    let defender_excluded_ids: BTreeSet<String> = scope
        .defender_excluded_device_ids
        .iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .filter(|id| !id.is_empty())
        .collect();
    let tamper_excluded_ids: BTreeSet<String> = scope
        .tamper_excluded_device_ids
        .iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .filter(|id| !id.is_empty())
        .collect();
    let windows_device_ids: Vec<&str> = managed_devices
        .iter()
        .filter(|device| {
            scope.should_read_protection_state(device, &defender_excluded_ids, &tamper_excluded_ids)
        })
        .map(|device| device.id.as_str())
        .collect();

    // Before the reads below, one per Windows device, which can use up the time of a large tenant.
    let (mut compliance_settings, antivirus_read) =
        if deadline_hit || managed_devices.is_empty() || compliance_policies.is_empty() {
            (
                BTreeMap::new(),
                !deadline_hit && compliance_policies_error.is_none(),
            )
        } else {
            let now = Instant::now();
            let share = deadline.saturating_duration_since(now) / SETTINGS_TIME_SHARE;
            compliance_settings(fetch, now + share).await
        };
    if !antivirus_read {
        for device in &managed_devices {
            let entry = compliance_settings
                .entry(device.id.to_ascii_lowercase())
                .or_default();
            entry.antivirus_unknown = entry.antivirus.is_none();
        }
    }

    let mut protection_states = BTreeMap::new();
    let mut protection_state_errors = BTreeMap::new();
    let mut protection_states_error = None;
    if deadline_hit && managed_devices_error == Some(SourceError::DeadlineExceeded) {
        protection_states_error = Some(SourceError::DeadlineExceeded);
    }
    let mut stop_error = None;
    for device_id in windows_device_ids {
        if let Some(error) = stop_error {
            protection_state_errors.insert(device_id.to_owned(), error);
            continue;
        }
        if deadline_hit || Instant::now() >= deadline {
            deadline_hit = true;
            protection_state_errors.insert(device_id.to_owned(), SourceError::DeadlineExceeded);
            protection_states_error.get_or_insert(SourceError::DeadlineExceeded);
            continue;
        }
        match tokio::time::timeout_at(deadline, fetch.get(windows_protection_state_url(device_id)))
            .await
        {
            Err(_) => {
                deadline_hit = true;
                protection_state_errors.insert(device_id.to_owned(), SourceError::DeadlineExceeded);
                protection_states_error.get_or_insert(SourceError::DeadlineExceeded);
            }
            Ok(Ok(body)) => match parse_windows_protection_state(device_id, &body) {
                Ok(state) => {
                    protection_states.insert(device_id.to_owned(), state);
                }
                Err(error) => {
                    protection_state_errors.insert(device_id.to_owned(), error);
                    protection_states_error.get_or_insert(error);
                }
            },
            Ok(Err(GraphError::NotFound)) => {
                protection_states.insert(device_id.to_owned(), None);
            }
            Ok(Err(error)) if Instant::now() >= deadline && error != GraphError::RateLimited => {
                deadline_hit = true;
                protection_state_errors.insert(device_id.to_owned(), SourceError::DeadlineExceeded);
                protection_states_error.get_or_insert(SourceError::DeadlineExceeded);
            }
            Ok(Err(error)) => {
                // `GET /deviceManagement/managedDevices/{id}/windowsProtectionState` is a single
                // per-device read, not a paginated listing, so `partial_listing` is always
                // `false` (never misclassified as `FailedPage` / `PaginationGap`).
                let classified = SourceError::from_graph(error, false);
                record_missing_permission(
                    &mut missing_permissions,
                    Some(classified),
                    MANAGED_DEVICES_READ,
                );
                protection_state_errors.insert(device_id.to_owned(), classified);
                if matches!(
                    classified,
                    SourceError::ExpiredCredential
                        | SourceError::MissingPermission
                        | SourceError::RateLimited
                ) {
                    protection_states_error = Some(classified);
                    stop_error = Some(classified);
                } else {
                    protection_states_error.get_or_insert(classified);
                }
            }
        }
    }

    Snapshot {
        tenant_id: tenant_id.to_owned(),
        observed_at: Utc::now(),
        missing_permissions: missing_permissions.into_iter().collect(),
        managed_devices,
        managed_devices_error,
        compliance_policies,
        compliance_policies_error,
        selected_policies,
        protection_states,
        protection_state_errors,
        protection_states_error,
        compliance_settings,
    }
}

/// A snapshot produced when authentication failed before any Microsoft Graph call could run.
pub fn unread_snapshot(
    tenant_id: &str,
    error: SourceError,
    observed_at: DateTime<Utc>,
) -> Snapshot {
    Snapshot {
        tenant_id: tenant_id.to_owned(),
        observed_at,
        missing_permissions: Vec::new(),
        managed_devices: Vec::new(),
        managed_devices_error: Some(error),
        compliance_policies: Vec::new(),
        compliance_policies_error: Some(error),
        selected_policies: Vec::new(),
        protection_states: BTreeMap::new(),
        protection_state_errors: BTreeMap::new(),
        protection_states_error: Some(error),
        compliance_settings: BTreeMap::new(),
    }
}
