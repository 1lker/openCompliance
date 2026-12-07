//! Read-only Microsoft Graph v1.0 collection for Microsoft Intune.
//!
//! Reuses `open_compliance_entra::entra::source::{Fetch, GRAPH, SourceError, list_all}` so every
//! call is a read-only GET against Microsoft Graph v1.0 (never Graph beta, never writes, and never
//! requests BitLocker or FileVault recovery keys).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_entra::entra::source::{Fetch, GRAPH, SourceError as GraphError, list_all};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::constants::{
    CONFIGURATION_READ, MANAGED_DEVICES_READ, Platform, valid_intune_id,
};
use crate::connector_contract::CoverageReason;

/// Why a Microsoft Graph v1.0 read for Intune did not finish.
///
/// Strictly separates expired/invalid credentials (HTTP 401), missing permissions (HTTP 403),
/// Microsoft Graph throttling (HTTP 429), failed/truncated pages, and transient source errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneSourceError)]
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
}

impl SourceError {
    pub fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::MissingPermission => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::FailedPage => CoverageReason::PaginationGap,
            Self::ExpiredCredential | Self::Unavailable => CoverageReason::SourceUnavailable,
        }
    }

    /// Maps an Entra Graph client error into Intune's classified error, treating a mid-listing
    /// transport error (when earlier pages already returned items) as a failed page.
    pub fn from_graph(error: GraphError, partial_listing: bool) -> Self {
        match error {
            GraphError::Refused => Self::MissingPermission,
            GraphError::Unauthorized | GraphError::NoToken => Self::ExpiredCredential,
            GraphError::RateLimited => Self::RateLimited,
            GraphError::PaginationGap => Self::FailedPage,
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneManagedDevice)]
pub struct ManagedDevice {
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
    /// True when Graph returned a non-null `lastSyncDateTime` value that could not be parsed as
    /// RFC 3339, so the device stays undecided rather than passing.
    pub last_sync_unparseable: bool,
    #[schema(required = true)]
    pub managed_device_owner_type: Option<String>,
    #[schema(required = true)]
    pub management_agent: Option<String>,
}

/// One Microsoft Intune device compliance policy from
/// `GET /v1.0/deviceManagement/deviceCompliancePolicies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneCompliancePolicy)]
pub struct CompliancePolicy {
    pub id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub odata_type: Option<String>,
}

/// One per-device status record from
/// `GET /v1.0/deviceManagement/deviceCompliancePolicies/{id}/deviceStatuses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntunePolicyDeviceStatus)]
pub struct PolicyDeviceStatus {
    pub id: String,
    #[schema(required = true)]
    pub device_id: Option<String>,
    #[schema(required = true)]
    pub device_display_name: Option<String>,
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    #[schema(required = true)]
    pub status: Option<String>,
    #[schema(required = true)]
    pub last_reported_date_time: Option<DateTime<Utc>>,
    pub last_reported_unparseable: bool,
}

/// One per-setting summary record from
/// `GET /v1.0/deviceManagement/deviceCompliancePolicies/{id}/deviceSettingStateSummaries`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneSettingStateSummary)]
pub struct SettingStateSummary {
    pub id: String,
    #[schema(required = true)]
    pub setting_name: Option<String>,
    pub compliant_device_count: u32,
    pub non_compliant_device_count: u32,
    pub error_device_count: u32,
    pub conflict_device_count: u32,
    pub unknown_device_count: u32,
    pub not_applicable_device_count: u32,
}

/// Collected per-policy status and setting summary data for one operator-selected policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneSelectedPolicyEvidence)]
pub struct SelectedPolicyEvidence {
    pub policy_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub odata_type: Option<String>,
    pub device_statuses: Vec<PolicyDeviceStatus>,
    #[schema(required = true)]
    pub device_statuses_error: Option<SourceError>,
    pub setting_summaries: Vec<SettingStateSummary>,
    #[schema(required = true)]
    pub setting_summaries_error: Option<SourceError>,
}

/// Microsoft Defender protection state from
/// `GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneWindowsProtectionState)]
pub struct WindowsProtectionState {
    pub device_id: String,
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
    pub last_reported_unparseable: bool,
}

/// Everything one Microsoft Intune run read from Microsoft Graph v1.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneSnapshot)]
pub struct Snapshot {
    pub tenant_id: String,
    pub observed_at: DateTime<Utc>,
    /// Application permissions that Microsoft Graph refused (HTTP 403), sorted and deduplicated.
    pub missing_permissions: Vec<String>,
    pub managed_devices: Vec<ManagedDevice>,
    #[schema(required = true)]
    pub managed_devices_error: Option<SourceError>,
    pub compliance_policies: Vec<CompliancePolicy>,
    #[schema(required = true)]
    pub compliance_policies_error: Option<SourceError>,
    /// Per-policy statuses and setting summaries read for each operator-selected policy ID.
    pub selected_policies: Vec<SelectedPolicyEvidence>,
    /// Protection state read for each Windows managed device (`None` when Graph returned 404 or
    /// empty protection state).
    pub protection_states: BTreeMap<String, Option<WindowsProtectionState>>,
    #[schema(required = true)]
    pub protection_states_error: Option<SourceError>,
}

pub fn managed_devices_url() -> String {
    format!(
        "{GRAPH}/deviceManagement/managedDevices?$select=id,deviceName,serialNumber,operatingSystem,osVersion,isEncrypted,userPrincipalName,lastSyncDateTime,managedDeviceOwnerType,managementAgent"
    )
}

pub fn compliance_policies_url() -> String {
    format!("{GRAPH}/deviceManagement/deviceCompliancePolicies")
}

pub fn policy_device_statuses_url(policy_id: &str) -> String {
    format!("{GRAPH}/deviceManagement/deviceCompliancePolicies/{policy_id}/deviceStatuses")
}

pub fn policy_setting_summaries_url(policy_id: &str) -> String {
    format!(
        "{GRAPH}/deviceManagement/deviceCompliancePolicies/{policy_id}/deviceSettingStateSummaries"
    )
}

pub fn windows_protection_state_url(device_id: &str) -> String {
    format!("{GRAPH}/deviceManagement/managedDevices/{device_id}/windowsProtectionState")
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

fn parse_windows_protection_state(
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
        product_status: text(body, "productStatus"),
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

/// Reads managed devices, compliance policies, per-device policy statuses for
/// `selected_policy_ids`, and `windowsProtectionState` for each Windows managed device over
/// Microsoft Graph v1.0.
pub async fn snapshot(
    fetch: &impl Fetch,
    tenant_id: &str,
    selected_policy_ids: &[String],
) -> Snapshot {
    let mut missing_permissions = BTreeSet::new();

    let devices_listing = list_all(fetch, managed_devices_url()).await;
    let partial_devices = !devices_listing.items.is_empty();
    let (managed_devices, managed_devices_error) = match (
        devices_listing.gap,
        parse_managed_devices(&devices_listing.items),
    ) {
        (None, Ok(devices)) => (devices, None),
        (None, Err(error)) => (Vec::new(), Some(error)),
        (Some(gap), Ok(devices)) => (devices, Some(SourceError::from_graph(gap, partial_devices))),
        (Some(gap), Err(_)) => (
            Vec::new(),
            Some(SourceError::from_graph(gap, partial_devices)),
        ),
    };
    record_missing_permission(
        &mut missing_permissions,
        managed_devices_error,
        MANAGED_DEVICES_READ,
    );

    let policies_listing = list_all(fetch, compliance_policies_url()).await;
    let partial_policies = !policies_listing.items.is_empty();
    let (compliance_policies, compliance_policies_error) = match (
        policies_listing.gap,
        parse_compliance_policies(&policies_listing.items),
    ) {
        (None, Ok(policies)) => (policies, None),
        (None, Err(error)) => (Vec::new(), Some(error)),
        (Some(gap), Ok(policies)) => (
            policies,
            Some(SourceError::from_graph(gap, partial_policies)),
        ),
        (Some(gap), Err(_)) => (
            Vec::new(),
            Some(SourceError::from_graph(gap, partial_policies)),
        ),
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
    let normalized_selected: BTreeSet<String> = selected_policy_ids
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
            let statuses_listing = list_all(fetch, policy_device_statuses_url(policy_id)).await;
            let partial_statuses = !statuses_listing.items.is_empty();
            let (device_statuses, device_statuses_error) = match (
                statuses_listing.gap,
                parse_policy_device_statuses(&statuses_listing.items),
            ) {
                (None, Ok(statuses)) => (statuses, None),
                (None, Err(error)) => (Vec::new(), Some(error)),
                (Some(gap), Ok(statuses)) => (
                    statuses,
                    Some(SourceError::from_graph(gap, partial_statuses)),
                ),
                (Some(gap), Err(_)) => (
                    Vec::new(),
                    Some(SourceError::from_graph(gap, partial_statuses)),
                ),
            };
            record_missing_permission(
                &mut missing_permissions,
                device_statuses_error,
                CONFIGURATION_READ,
            );

            let summaries_listing =
                list_all(fetch, policy_setting_summaries_url(policy_id)).await;
            let partial_summaries = !summaries_listing.items.is_empty();
            let (setting_summaries, setting_summaries_error) = match (
                summaries_listing.gap,
                parse_setting_summaries(&summaries_listing.items),
            ) {
                (None, Ok(summaries)) => (summaries, None),
                (None, Err(error)) => (Vec::new(), Some(error)),
                (Some(GraphError::NotFound), _) => (Vec::new(), None),
                (Some(gap), Ok(summaries)) => (
                    summaries,
                    Some(SourceError::from_graph(gap, partial_summaries)),
                ),
                (Some(gap), Err(_)) => (
                    Vec::new(),
                    Some(SourceError::from_graph(gap, partial_summaries)),
                ),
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

    let mut protection_states = BTreeMap::new();
    let mut protection_states_error = None;
    let windows_device_ids: Vec<&str> = managed_devices
        .iter()
        .filter(|device| {
            device
                .operating_system
                .as_deref()
                .and_then(Platform::from_graph_os)
                == Some(Platform::Windows)
        })
        .map(|device| device.id.as_str())
        .collect();
    for device_id in windows_device_ids {
        match fetch.get(windows_protection_state_url(device_id)).await {
            Ok(body) => match parse_windows_protection_state(device_id, &body) {
                Ok(state) => {
                    protection_states.insert(device_id.to_owned(), state);
                }
                Err(error) => {
                    protection_states_error.get_or_insert(error);
                }
            },
            Err(GraphError::NotFound) => {
                protection_states.insert(device_id.to_owned(), None);
            }
            Err(error) => {
                let classified = SourceError::from_graph(error, !protection_states.is_empty());
                record_missing_permission(
                    &mut missing_permissions,
                    Some(classified),
                    MANAGED_DEVICES_READ,
                );
                protection_states_error.get_or_insert(classified);
                if matches!(
                    classified,
                    SourceError::ExpiredCredential
                        | SourceError::MissingPermission
                        | SourceError::RateLimited
                ) {
                    break;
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
        protection_states_error,
    }
}

/// A snapshot produced when authentication failed before any Microsoft Graph call could run.
pub fn unread_snapshot(tenant_id: &str, error: SourceError, observed_at: DateTime<Utc>) -> Snapshot {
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
        protection_states_error: Some(error),
    }
}
