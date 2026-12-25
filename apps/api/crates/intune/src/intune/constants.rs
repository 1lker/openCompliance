//! Authoritative Microsoft Graph v1.0 and Microsoft Intune constants, permission strings, rate
//! limits, and normalization helpers for the Microsoft Intune connector.
//!
//! Every permission name, throttling number, and provider default cites its official Microsoft
//! Learn reference read on 2026-12-04. Where Microsoft does not state a default for an operator
//! parameter (including the device sync window, owner types, platforms, excluded devices, and
//! selected compliance policies), no value is invented here and the parameter remains unset until
//! configured by an operator.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Read-only Microsoft Graph application permission for listing Intune managed devices and
/// reading `windowsProtectionState` per device. Never use `ReadWrite.All`.
///
/// Sources (read 2026-12-04):
/// - <https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/intune-devices-windowsprotectionstate-get?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/permissions-reference>
pub(crate) const MANAGED_DEVICES_READ: &str = "DeviceManagementManagedDevices.Read.All";

/// Read-only Microsoft Graph application permission for listing Intune device compliance policies,
/// per-device compliance statuses, and per-setting compliance summaries. Never use `ReadWrite.All`.
///
/// Sources (read 2026-12-04):
/// - <https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancepolicy-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancedevicestatus-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-settingstatedevicesummary-list?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/permissions-reference>
pub(crate) const CONFIGURATION_READ: &str = "DeviceManagementConfiguration.Read.All";

/// Licence prerequisite stated on every Microsoft Graph Intune reference page (read 2026-12-04).
/// Standalone Intune only; Configuration Manager hybrid deployments are not supported for MDM
/// scenarios (<https://learn.microsoft.com/en-us/graph/api/resources/intune-graph-overview?view=graph-rest-1.0>).
pub(crate) const INTUNE_LICENCE: &str = "Active Microsoft Intune licence (standalone Intune; hybrid Configuration Manager is not supported)";

/// Microsoft Graph throttling window in seconds for Intune service limits.
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub(crate) const THROTTLING_WINDOW_SECONDS: u32 = 20;

/// Microsoft Graph throttling limit for Intune managed devices per tenant across all apps per
/// 20 seconds (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub(crate) const MANAGED_DEVICES_TENANT_LIMIT_PER_20S: u32 = 4000;

/// Microsoft Graph throttling limit for Intune managed devices per app per tenant per 20 seconds
/// (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub(crate) const MANAGED_DEVICES_APP_LIMIT_PER_20S: u32 = 2000;

/// Microsoft Graph throttling limit for other Intune service groups (including device
/// configuration and RBAC) per tenant across all apps per 20 seconds (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub(crate) const OTHER_INTUNE_TENANT_LIMIT_PER_20S: u32 = 2000;

/// Microsoft Graph throttling limit for other Intune service groups per app per tenant per
/// 20 seconds (any method).
/// Source: <https://learn.microsoft.com/en-us/graph/throttling-limits> (read 2026-12-04).
pub(crate) const OTHER_INTUNE_APP_LIMIT_PER_20S: u32 = 1000;

/// Microsoft Intune's default compliance status validity period in days (configurable 1 to 120
/// days). Recorded as the nearest provider value in docs and product-owner notes, NOT used as a
/// hardcoded sync-limit default because it governs compliance validity rather than device sync
/// freshness.
/// Source: <https://learn.microsoft.com/en-us/intune/device-security/compliance/overview>
/// (read 2026-12-04).
pub(crate) const INTUNE_COMPLIANCE_VALIDITY_DEFAULT_DAYS: u16 = 30;
pub(crate) const INTUNE_COMPLIANCE_VALIDITY_MIN_DAYS: u16 = 1;
pub(crate) const INTUNE_COMPLIANCE_VALIDITY_MAX_DAYS: u16 = 120;

/// Longest Intune managed device or compliance policy identifier accepted in settings and URL
/// path segments.
pub(crate) const MAX_ID_LENGTH: usize = 128;

/// Validates an Intune managed device or compliance policy identifier for operator settings and
/// safe Graph path interpolation: non-empty, bounded, ASCII alphanumeric plus `-` and `_`.
pub(crate) fn valid_intune_id(value: &str) -> bool {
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

pub(crate) fn valid_owner_type(raw: &str) -> bool {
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
}

/// Classification of Microsoft Graph `managedDevice.operatingSystem` strings.
///
/// Separates the six operator-selectable platforms from Microsoft-documented non-computer or
/// non-included Intune platforms (out of scope) and blank/unrecognized strings (insufficient
/// evidence).
///
/// Sources:
/// - `managedDevice` resource (`operatingSystem` property):
///   <https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0>
/// - Intune `deviceType` enum (`windowsRT`, `winMO6`, `windowsPhone`, `winCE`, `winEmbedded`,
///   `holoLens`, `surfaceHub`, `chromeOS`, `visionOS`, `tvOS`, `blackberry`, `palm`, `nokia`,
///   `unix`) — Graph `beta` enum reference used solely for OS-string normalization; all runtime
///   API calls stay on Graph `v1.0`:
///   <https://learn.microsoft.com/en-us/graph/api/resources/intune-shared-devicetype?view=graph-rest-beta>
/// - Operating systems supported by Microsoft Intune (Android, iOS/iPadOS, Linux, macOS, tvOS,
///   visionOS, Windows 10/11, ChromeOS; Windows RT, Windows Phone, and Windows Mobile are
///   discontinued legacy non-computer platforms):
///   <https://learn.microsoft.com/en-us/intune/fundamentals/ref-supported-platforms>
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphOs {
    /// One of the six canonical operator-selectable platforms (`windows`, `macos`, `ios`,
    /// `ipados`, `android`, `linux`).
    Platform(Platform),
    /// A Microsoft-documented non-computer or non-included Intune OS (such as Windows Phone,
    /// Windows Mobile, Windows RT, ChromeOS, visionOS, or tvOS); treated as out of scope rather
    /// than `PlatformUnknown`.
    OtherRecognized(&'static str),
    /// Blank or unrecognized `operatingSystem` string; fails closed to `PlatformUnknown`.
    Unknown,
}

/// Classifies a Microsoft Graph `managedDevice.operatingSystem` string using Microsoft's
/// documented Intune operating system and `deviceType` values.
///
/// Non-computer and legacy Windows variants (`Windows Phone`, `WindowsPhone`, `Windows Mobile`,
/// `WindowsMobile`, `WinMO6`, `WindowsRT`, `Windows RT`, `WinCE`, `Windows CE`, `WinEmbedded`,
/// `Windows Embedded`, `HoloLens`, `Windows Holographic`) as well as non-included Intune
/// platforms (`ChromeOS`, `visionOS`, `tvOS`, `watchOS`, `BlackBerry`, `Palm`, `Nokia`, `Unix`)
/// classify as [`GraphOs::OtherRecognized`] so they are out of scope rather than
/// `PlatformUnknown` or `Platform::Windows`.
///
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0>
/// - Graph `beta` `deviceType` enum reference used solely for OS-string normalization (all runtime
///   API calls stay on Graph `v1.0`):
///   <https://learn.microsoft.com/en-us/graph/api/resources/intune-shared-devicetype?view=graph-rest-beta>
/// - <https://learn.microsoft.com/en-us/intune/fundamentals/ref-supported-platforms>
pub(crate) fn classify_graph_os(raw: Option<&str>) -> GraphOs {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return GraphOs::Unknown;
    };
    let lower = raw.to_ascii_lowercase();
    if lower == "windows phone"
        || lower == "windowsphone"
        || lower.starts_with("windows phone ")
        || lower.starts_with("windowsphone ")
    {
        GraphOs::OtherRecognized("windows_phone")
    } else if lower == "windows mobile"
        || lower == "windowsmobile"
        || lower == "winmo6"
        || lower.starts_with("windows mobile ")
        || lower.starts_with("windowsmobile ")
        || lower.starts_with("windows 10 mobile")
    {
        GraphOs::OtherRecognized("windows_mobile")
    } else if lower == "windowsrt"
        || lower == "windows rt"
        || lower.starts_with("windows rt ")
        || lower.starts_with("windowsrt ")
    {
        GraphOs::OtherRecognized("windows_rt")
    } else if lower == "wince"
        || lower == "windows ce"
        || lower.starts_with("windows ce ")
        || lower.starts_with("wince ")
    {
        GraphOs::OtherRecognized("windows_ce")
    } else if lower == "winembedded"
        || lower == "windows embedded"
        || lower.starts_with("windows embedded ")
        || lower.starts_with("winembedded ")
    {
        GraphOs::OtherRecognized("windows_embedded")
    } else if lower == "hololens"
        || lower == "windows holographic"
        || lower.starts_with("windows holographic ")
    {
        GraphOs::OtherRecognized("hololens")
    } else if lower == "chromeos"
        || lower == "chrome os"
        || lower.starts_with("chromeos ")
        || lower.starts_with("chrome os ")
    {
        GraphOs::OtherRecognized("chromeos")
    } else if lower == "visionos"
        || lower == "vision os"
        || lower.starts_with("visionos ")
        || lower.starts_with("vision os ")
    {
        GraphOs::OtherRecognized("visionos")
    } else if lower == "tvos"
        || lower == "tv os"
        || lower.starts_with("tvos ")
        || lower.starts_with("tv os ")
    {
        GraphOs::OtherRecognized("tvos")
    } else if lower == "watchos"
        || lower == "watch os"
        || lower.starts_with("watchos ")
        || lower.starts_with("watch os ")
    {
        GraphOs::OtherRecognized("watchos")
    } else if lower == "blackberry" || lower.starts_with("blackberry ") {
        GraphOs::OtherRecognized("blackberry")
    } else if lower == "palm" || lower.starts_with("palm ") {
        GraphOs::OtherRecognized("palm")
    } else if lower == "nokia" || lower.starts_with("nokia ") {
        GraphOs::OtherRecognized("nokia")
    } else if lower == "unix" || lower.starts_with("unix ") {
        GraphOs::OtherRecognized("unix")
    } else if lower == "windows"
        || lower.starts_with("windows ")
        || matches!(lower.as_str(), "windows10" | "windows11")
    {
        GraphOs::Platform(Platform::Windows)
    } else if lower == "macos"
        || lower == "macmdm"
        || lower == "osx"
        || lower == "os x"
        || lower.starts_with("macos ")
        || lower.starts_with("mac os")
    {
        GraphOs::Platform(Platform::Macos)
    } else if lower == "ipados" || lower.starts_with("ipados ") || lower == "ipad" {
        GraphOs::Platform(Platform::Ipados)
    } else if lower == "ios" || lower.starts_with("ios ") || lower == "iphone" {
        GraphOs::Platform(Platform::Ios)
    } else if lower == "android"
        || lower.starts_with("android ")
        || matches!(
            lower.as_str(),
            "androidenterprise"
                | "androidforwork"
                | "androidngeo"
                | "androidngms"
                | "androidopensourceproject"
                | "androidworkprofile"
        )
    {
        GraphOs::Platform(Platform::Android)
    } else if lower == "linux" || lower.starts_with("linux ") {
        GraphOs::Platform(Platform::Linux)
    } else {
        GraphOs::Unknown
    }
}

pub(crate) fn valid_platform_setting(raw: &str) -> bool {
    Platform::parse_setting(raw).is_some()
}

/// Whether a `managedDevice.managementAgent` string explicitly indicates a Configuration Manager
/// (hybrid / SCCM) device rather than standalone Intune MDM. Standalone Intune only is in scope.
pub(crate) fn is_config_manager_agent(agent: Option<&str>) -> bool {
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

/// Microsoft Graph `v1.0` `@odata.type` for Windows 10/11 device compliance policies.
///
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta>
pub(crate) const WINDOWS10_COMPLIANCE_POLICY_ODATA_TYPE: &str =
    "#microsoft.graph.windows10CompliancePolicy";

/// Returns `true` when `@odata.type` identifies a Windows 10/11 compliance policy.
pub(crate) fn is_windows10_compliance_policy(odata_type: Option<&str>) -> bool {
    odata_type.is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case(WINDOWS10_COMPLIANCE_POLICY_ODATA_TYPE)
    })
}

/// Returns `true` when a `settingStateDeviceSummary.settingName` identifies one of the four active
/// Windows 10/11 anti-malware or antivirus protection settings (`defenderEnabled`, `rtpEnabled`,
/// `signatureOutOfDate`, `antivirusRequired`) or its Intune display label.
///
/// Strips an optional dotted prefix (such as `Windows10CompliancePolicy.`) and an optional leading
/// `"Require "` UI prefix. Explicitly rejects non-active or unrelated settings such as
/// `defenderVersion`, `antiSpywareRequired`, `earlyLaunchAntiMalwareDriverEnabled`,
/// `bitLockerEnabled`, `passwordRequired`, `firewallRequired`, and `storageRequireEncryption`.
///
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-settingstatedevicesummary?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta>
/// - <https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-windows-settings>
pub(crate) fn is_antimalware_setting_name(setting_name: Option<&str>) -> bool {
    let Some(raw) = setting_name
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    let tail = lower
        .rsplit('.')
        .next()
        .map(str::trim)
        .unwrap_or(lower.as_str());
    let normalized = tail.strip_prefix("require ").map(str::trim).unwrap_or(tail);
    matches!(
        normalized,
        "defenderenabled"
            | "rtpenabled"
            | "signatureoutofdate"
            | "antivirusrequired"
            | "microsoft defender antimalware"
            | "real-time protection"
            | "microsoft defender antimalware security intelligence up-to-date"
            | "antivirus"
    )
}

/// A compliance setting that states one of the security settings the device register shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PostureSetting {
    ScreenLock,
    Firewall,
    Antivirus,
}

/// Which security setting a `deviceCompliancePolicySettingStateSummary.setting` ("the setting class
/// name and property name", such as `Windows10CompliancePolicy.ActiveFirewallRequired`) states.
/// Requiring a password alone does not say that the device locks itself, so it is not a screen lock.
///
/// Sources:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-devicecompliancepolicysettingstatesummary?view=graph-rest-1.0>
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10compliancepolicy?view=graph-rest-beta>
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-macoscompliancepolicy?view=graph-rest-1.0>
pub(crate) fn posture_setting(setting: &str) -> Option<PostureSetting> {
    let (_, property) = setting.trim().rsplit_once('.')?;
    match property.to_ascii_lowercase().as_str() {
        "passwordminutesofinactivitybeforelock" | "passcodeminutesofinactivitybeforelock" => {
            Some(PostureSetting::ScreenLock)
        }
        "activefirewallrequired" | "firewallenabled" => Some(PostureSetting::Firewall),
        "antivirusrequired" => Some(PostureSetting::Antivirus),
        _ => None,
    }
}

/// What a `complianceStatus` says about a setting of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ComplianceState {
    Met,
    NotMet,
    /// No policy asks for the setting here.
    NotAsked,
    /// Unknown, an error or a conflict between policies: the setting may be off.
    Undecided,
}

/// Source: <https://learn.microsoft.com/en-us/graph/api/resources/intune-shared-compliancestatus?view=graph-rest-1.0>
pub(crate) fn compliance_state(state: &str) -> ComplianceState {
    match state.trim().to_ascii_lowercase().as_str() {
        "compliant" | "remediated" => ComplianceState::Met,
        "noncompliant" => ComplianceState::NotMet,
        "notapplicable" | "notassigned" => ComplianceState::NotAsked,
        _ => ComplianceState::Undecided,
    }
}

/// Critical unhealthy flags in Microsoft Graph `v1.0` `windowsDefenderProductStatus`
/// (`IsFlags="true"`).
///
/// Source:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-windowsdefenderproductstatus?view=graph-rest-1.0>
pub(crate) const CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS: [(u32, &str); 8] = [
    (1, "serviceNotRunning"),
    (2, "serviceStartedWithoutMalwareProtection"),
    (32, "avSignaturesOutOfDate"),
    (64, "asSignaturesOutOfDate"),
    (16_384, "productExpired"),
    (131_072, "threatRemediationFailedCritically"),
    (1_048_576, "platformOutOfDate"),
    (8_388_608, "signatureOrPlatformEndOfLifeIsPastOrIsImpending"),
];

/// Documented non-critical `windowsDefenderProductStatus` member names in Microsoft Graph `v1.0`
/// (together with [`CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS`], all 26 CSDL enum members).
///
/// Source:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-windowsdefenderproductstatus?view=graph-rest-1.0>
const NON_CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS: [&str; 18] = [
    "noStatus",
    "pendingFullScanDueToThreatAction",
    "pendingRebootDueToThreatAction",
    "pendingManualStepsDueToThreatAction",
    "noQuickScanHappenedForSpecifiedPeriod",
    "noFullScanHappenedForSpecifiedPeriod",
    "systemInitiatedScanInProgress",
    "systemInitiatedCleanInProgress",
    "samplesPendingSubmission",
    "productRunningInEvaluationMode",
    "productRunningInNonGenuineMode",
    "offlineScanRequired",
    "serviceShutdownAsPartOfSystemShutdown",
    "threatRemediationFailedNonCritically",
    "noStatusFlagsSet",
    "platformUpdateInProgress",
    "platformAboutToBeOutdated",
    "windowsSModeSignaturesInUseOnNonWin10SInstall",
];

/// Bitmask covering all 25 non-zero bit positions (`0..25`) defined in Microsoft Graph `v1.0`
/// `windowsDefenderProductStatus`. Any higher bit fails closed as unknown.
///
/// Source:
/// - <https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-windowsdefenderproductstatus?view=graph-rest-1.0>
pub(crate) const KNOWN_DEFENDER_PRODUCT_STATUS_MASK: u32 = (1 << 25) - 1;

/// Evaluation of Microsoft Graph `v1.0` `windowsProtectionState.productStatus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProductStatusVerdict {
    /// Recognized `windowsDefenderProductStatus` value with no critical failure flags.
    Healthy,
    /// One or more critical `windowsDefenderProductStatus` flags are set.
    Critical(Vec<&'static str>),
    /// Missing, empty, unrecognized member name, or unknown high bitmask bit; fails closed.
    Unknown,
}

/// Evaluates `windowsProtectionState.productStatus` as comma-separated flag names (case-insensitive)
/// and/or decimal `u32` bitmasks. Critical flags win over unknown tokens/bits; missing, empty, or
/// unrecognized values fail closed to [`ProductStatusVerdict::Unknown`].
pub(crate) fn assess_defender_product_status(product_status: Option<&str>) -> ProductStatusVerdict {
    let Some(raw) = product_status
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return ProductStatusVerdict::Unknown;
    };
    let mut critical = BTreeSet::new();
    let mut has_unknown = false;
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            has_unknown = true;
            continue;
        }
        if let Some((_, canonical)) = CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS
            .iter()
            .find(|(_, name)| token.eq_ignore_ascii_case(name))
        {
            critical.insert(*canonical);
        } else if NON_CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS
            .iter()
            .any(|name| token.eq_ignore_ascii_case(name))
        {
            // Documented non-critical status flag.
        } else if token.bytes().all(|byte| byte.is_ascii_digit()) {
            match token.parse::<u32>() {
                Ok(bits) => {
                    for &(bit, canonical) in &CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS {
                        if bits & bit != 0 {
                            critical.insert(canonical);
                        }
                    }
                    if bits & !KNOWN_DEFENDER_PRODUCT_STATUS_MASK != 0 {
                        has_unknown = true;
                    }
                }
                Err(_) => {
                    has_unknown = true;
                }
            }
        } else {
            has_unknown = true;
        }
    }
    if !critical.is_empty() {
        ProductStatusVerdict::Critical(critical.into_iter().collect())
    } else if has_unknown {
        ProductStatusVerdict::Unknown
    } else {
        ProductStatusVerdict::Healthy
    }
}
