//! Authoritative Microsoft Graph v1.0 and Microsoft Intune constants, permission strings, rate
//! limits, and normalization helpers for the Microsoft Intune connector.
//!
//! Every permission name, throttling number, and provider default cites its official Microsoft
//! Learn reference read on 2026-12-04. Where Microsoft does not state a default for an operator
//! parameter (including the device sync window, owner types, platforms, excluded devices, and
//! selected compliance policies), no value is invented here and the parameter remains unset until
//! configured by an operator.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Read-only Microsoft Graph application permission for listing Intune managed devices and
/// reading `windowsProtectionState` per device. Never use `ReadWrite.All`.
///
/// Sources (read 2026-12-04):
/// - <https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/intune-devices-windowsprotectionstate-get?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/permissions-reference>
pub const MANAGED_DEVICES_READ: &str = "DeviceManagementManagedDevices.Read.All";

/// Read-only Microsoft Graph application permission for listing Intune device compliance policies,
/// per-device compliance statuses, and per-setting compliance summaries. Never use `ReadWrite.All`.
///
/// Sources (read 2026-12-04):
/// - <https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancepolicy-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancedevicestatus-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-settingstatedevicesummary-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/permissions-reference>
pub const CONFIGURATION_READ: &str = "DeviceManagementConfiguration.Read.All";

/// Every Microsoft Graph application permission the shipped Intune checks request; all are
/// read-only and require tenant admin consent.
pub const PERMISSIONS_ALL: [&str; 2] = [MANAGED_DEVICES_READ, CONFIGURATION_READ];

/// Licence prerequisite stated on every Microsoft Graph Intune reference page (read 2026-12-04).
/// Standalone Intune only; Configuration Manager hybrid deployments are not supported for MDM
/// scenarios (<https://learn.microsoft.com/en-us/graph/api/resources/intune-graph-overview?view=graph-rest-1.0>).
pub const INTUNE_LICENCE: &str =
    "Active Microsoft Intune licence (standalone Intune; hybrid Configuration Manager is not supported)";

/// Microsoft Graph throttling window in seconds for Intune service limits.
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub const THROTTLING_WINDOW_SECONDS: u32 = 20;

/// Microsoft Graph throttling limit for Intune managed devices per tenant across all apps per
/// 20 seconds (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub const MANAGED_DEVICES_TENANT_LIMIT_PER_20S: u32 = 4000;

/// Microsoft Graph throttling limit for Intune managed devices per app per tenant per 20 seconds
/// (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub const MANAGED_DEVICES_APP_LIMIT_PER_20S: u32 = 2000;

/// Microsoft Graph throttling limit for other Intune service groups (including device
/// configuration and RBAC) per tenant across all apps per 20 seconds (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub const OTHER_INTUNE_TENANT_LIMIT_PER_20S: u32 = 2000;

/// Microsoft Graph throttling limit for other Intune service groups per app per tenant per
/// 20 seconds (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub const OTHER_INTUNE_APP_LIMIT_PER_20S: u32 = 1000;

/// Microsoft Intune's default compliance status validity period in days (configurable 1 to 120
/// days). Recorded as the nearest provider value in docs and product-owner notes, NOT used as a
/// hardcoded sync-limit default because it governs compliance validity rather than device sync
/// freshness.
/// Source: <https://learn.microsoft.com/en-us/intune/device-security/compliance/overview>
/// (read 2026-12-04).
pub const INTUNE_COMPLIANCE_VALIDITY_DEFAULT_DAYS: u16 = 30;
pub const INTUNE_COMPLIANCE_VALIDITY_MIN_DAYS: u16 = 1;
pub const INTUNE_COMPLIANCE_VALIDITY_MAX_DAYS: u16 = 120;

/// The last-sync window has no provider-stated default for sync freshness (IAN-221 records
/// Microsoft's 30-day compliance reporting window as the nearest provider value, not a sync limit),
/// so it stays unset until configured by an operator.
pub const MAX_DAYS_SINCE_LAST_SYNC_DEFAULT: Option<u16> = None;

/// Longest Intune managed device or compliance policy identifier accepted in settings and URL
/// path segments.
pub const MAX_ID_LENGTH: usize = 128;

/// Validates an Intune managed device or compliance policy identifier for operator settings and
/// safe Graph path interpolation: non-empty, bounded, ASCII alphanumeric plus `-` and `_`.
pub fn valid_intune_id(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=MAX_ID_LENGTH).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Device ownership as Microsoft Graph `managedDevice.managedDeviceOwnerType` reports it.
/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneOwnerType)]
pub enum OwnerType {
    Company,
    Personal,
    Unknown,
}

impl OwnerType {
    pub const ALL: [Self; 3] = [Self::Company, Self::Personal, Self::Unknown];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Company => "company",
            Self::Personal => "personal",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "company" => Some(Self::Company),
            "personal" => Some(Self::Personal),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

pub fn valid_owner_type(raw: &str) -> bool {
    OwnerType::parse(raw).is_some()
}

/// Canonical managed device platform keys normalized from Microsoft Graph
/// `managedDevice.operatingSystem`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntunePlatform)]
pub enum Platform {
    Windows,
    Macos,
    Ios,
    Ipados,
    Android,
    Linux,
}

impl Platform {
    pub const ALL: [Self; 6] = [
        Self::Windows,
        Self::Macos,
        Self::Ios,
        Self::Ipados,
        Self::Android,
        Self::Linux,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Ios => "ios",
            Self::Ipados => "ipados",
            Self::Android => "android",
            Self::Linux => "linux",
        }
    }

    /// Parses an operator setting value for `included_platforms` (exact canonical key,
    /// case-insensitive).
    pub fn parse_setting(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "windows" => Some(Self::Windows),
            "macos" => Some(Self::Macos),
            "ios" => Some(Self::Ios),
            "ipados" => Some(Self::Ipados),
            "android" => Some(Self::Android),
            "linux" => Some(Self::Linux),
            _ => None,
        }
    }

    /// Normalizes a Microsoft Graph `managedDevice.operatingSystem` string to a canonical platform.
    /// Excludes Windows Phone / Windows Mobile from `Platform::Windows` so Windows-computer checks
    /// never mistake mobile handsets for Windows computers.
    pub fn from_graph_os(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower == "windows"
            || (lower.starts_with("windows ")
                && !lower.contains("phone")
                && !lower.contains("mobile"))
            || matches!(lower.as_str(), "windows10" | "windows11" | "windowsrt")
        {
            Some(Self::Windows)
        } else if lower == "macos"
            || lower == "macmdm"
            || lower == "osx"
            || lower == "os x"
            || lower.starts_with("macos ")
            || lower.starts_with("mac os")
        {
            Some(Self::Macos)
        } else if lower == "ipados" || lower.starts_with("ipados ") || lower == "ipad" {
            Some(Self::Ipados)
        } else if lower == "ios" || lower.starts_with("ios ") || lower == "iphone" {
            Some(Self::Ios)
        } else if lower == "android"
            || lower.starts_with("android ")
            || matches!(
                lower.as_str(),
                "androidenterprise"
                    | "androidforwork"
                    | "androidngeo"
                    | "androidopensourceproject"
                    | "androidworkprofile"
            )
        {
            Some(Self::Android)
        } else if lower == "linux" || lower.starts_with("linux ") {
            Some(Self::Linux)
        } else {
            None
        }
    }
}

pub fn valid_platform_setting(raw: &str) -> bool {
    Platform::parse_setting(raw).is_some()
}

/// Whether a `managedDevice.managementAgent` string explicitly indicates a Configuration Manager
/// (hybrid / SCCM) device rather than standalone Intune MDM. Standalone Intune only is in scope.
pub fn is_config_manager_agent(agent: Option<&str>) -> bool {
    let Some(agent) = agent.map(str::trim).filter(|value| !value.is_empty()) else {
        return false;
    };
    let lower = agent.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "configurationmanagerclient"
            | "configurationmanagerclientmdm"
            | "configurationmanagerclientmdmeas"
            | "configmanager"
            | "sccm"
    )
}
