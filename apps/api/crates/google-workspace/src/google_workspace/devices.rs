//! Managed ChromeOS and mobile devices read through the Google Admin SDK Directory API, and the
//! Essential Eight E8-PO rule (`ISM-1407`, `ISM-1501`).
//!
//! ChromeOS exposes Google's native `autoUpdateExpiration` (official vendor end-of-support
//! timestamp) directly, so any active ChromeOS device past its `autoUpdateExpiration` fails
//! `ISM-1501` unconditionally. N/N-1 release checks (`ISM-1407`) and mobile OS support checks
//! (`ISM-1501`) judge against operator-configured supported releases and sync-age limits, leaving
//! both unset by default rather than inventing thresholds.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    Directory, MAX_BODY, MAX_TOKEN_LENGTH, Outcome, SourceError,
    constants::{CHROMEOS_DEVICES_PAGE_SIZE, MOBILE_DEVICES_PAGE_SIZE},
};

const MAX_PAGE_BYTES: usize = 300 * MAX_BODY;
const MAX_VERSION_COMPONENT: u32 = 9999;

/// Partial-response field selectors for Admin SDK `chromeosdevices.list` and `mobiledevices.list`:
/// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/chromeosdevices>.
const CHROMEOS_FIELDS: &str = "chromeosdevices(deviceId,status,lastSync,osVersion,platformVersion,autoUpdateThrough,autoUpdateExpiration,supportEndDate,orgUnitPath),nextPageToken";
const MOBILE_FIELDS: &str = "mobiledevices(resourceId,deviceId,status,lastSync,os,releaseVersion,buildNumber,securityPatchLevel,type),nextPageToken";

/// Operating system family for Workspace-managed endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsPlatform {
    ChromeOs,
    Android,
    Ios,
    IpadOs,
}

impl OsPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChromeOs => "chromeos",
            Self::Android => "android",
            Self::Ios => "ios",
            Self::IpadOs => "ipados",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chromeos" => Some(Self::ChromeOs),
            "android" => Some(Self::Android),
            "ios" => Some(Self::Ios),
            "ipados" => Some(Self::IpadOs),
            _ => None,
        }
    }
}

impl fmt::Display for OsPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed OS version for an observed device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsVersion {
    pub platform: OsPlatform,
    pub major: u32,
    pub minor: Option<u32>,
}

/// One operator-configured supported OS release (`<platform>:<major>[.<minor>]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SupportedRelease {
    pub platform: OsPlatform,
    pub major: u32,
    pub minor: Option<u32>,
}

impl SupportedRelease {
    /// Whether `version` satisfies this supported release. A release without a minor number matches
    /// any minor under that major version; a release with a minor requires both major and minor.
    pub fn matches(self, version: OsVersion) -> bool {
        self.platform == version.platform
            && self.major == version.major
            && match self.minor {
                None => true,
                Some(minor) => version.minor == Some(minor),
            }
    }

    pub fn canonical(self) -> String {
        match self.minor {
            Some(minor) => format!("{}:{}.{}", self.platform.as_str(), self.major, minor),
            None => format!("{}:{}", self.platform.as_str(), self.major),
        }
    }
}

/// Parses a supported release token such as `chromeos:132`, `android:15`, `ios:18.2`, or
/// `ipados:18`. Trims whitespace and ignores case.
pub fn parse_supported_release(raw: &str) -> Option<SupportedRelease> {
    let trimmed = raw.trim();
    let (platform_str, version_str) = trimmed.split_once(':')?;
    let platform = OsPlatform::parse(platform_str)?;
    let version = version_str.trim();
    let mut parts = version.split('.');
    let major_str = parts.next()?;
    if major_str.is_empty() || !major_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major = major_str
        .parse::<u32>()
        .ok()
        .filter(|v| (1..=MAX_VERSION_COMPONENT).contains(v))?;
    let minor = match parts.next() {
        None => None,
        Some(minor_str) => {
            if minor_str.is_empty() || !minor_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(
                minor_str
                    .parse::<u32>()
                    .ok()
                    .filter(|&v| v <= MAX_VERSION_COMPONENT)?,
            )
        }
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SupportedRelease {
        platform,
        major,
        minor,
    })
}

/// Whether `raw` is a canonical supported OS release entry for test settings (rejecting interior
/// whitespace or leading zeros such as `chromeos: 132` or `chromeos:0132`).
pub fn valid_supported_release(raw: &str) -> bool {
    let trimmed = raw.trim();
    parse_supported_release(trimmed)
        .is_some_and(|release| trimmed.eq_ignore_ascii_case(&release.canonical()))
}

/// Parses ChromeOS `autoUpdateThrough` (RFC3339, `YYYY-MM-DD`, or `YYYY-MM`), deprecated
/// `autoUpdateExpiration` (epoch milliseconds as a positive integer string), or `supportEndDate`.
///
/// Date-only (`YYYY-MM-DD`) and year-month (`YYYY-MM`) "through" dates are evaluated inclusively
/// through the final moment of that UTC day (`23:59:59.999999999Z`):
/// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/chromeosdevices>.
pub(crate) fn parse_auto_update_expiration(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let millis = trimmed.parse::<i64>().ok().filter(|&ms| ms > 0)?;
        return DateTime::from_timestamp_millis(millis);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        let utc = dt.with_timezone(&Utc);
        return (utc.timestamp() > 0).then_some(utc);
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let utc = date.and_hms_nano_opt(23, 59, 59, 999_999_999)?.and_utc();
        return (utc.timestamp() > 0).then_some(utc);
    }
    if let Some((year_str, month_str)) = trimmed.split_once('-')
        && year_str.len() == 4
        && month_str.len() == 2
        && year_str.bytes().all(|b| b.is_ascii_digit())
        && month_str.bytes().all(|b| b.is_ascii_digit())
    {
        let year = year_str.parse::<i32>().ok()?;
        let month = month_str.parse::<u32>().ok()?;
        if !(1..=12).contains(&month) {
            return None;
        }
        let (next_year, next_month) = if month == 12 {
            (year.checked_add(1)?, 1)
        } else {
            (year, month + 1)
        };
        let last_day = NaiveDate::from_ymd_opt(next_year, next_month, 1)?.pred_opt()?;
        let utc = last_day
            .and_hms_nano_opt(23, 59, 59, 999_999_999)?
            .and_utc();
        return (utc.timestamp() > 0).then_some(utc);
    }
    None
}

/// Parses a device `lastSync` RFC3339 timestamp, rejecting blank, unparseable, pre-epoch, and
/// future timestamps (`ts > now`) as telemetry gaps (consistent with Entra device sync checks).
pub fn parse_last_sync(raw: Option<&str>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .filter(|dt| dt.timestamp() > 0 && *dt <= now)
}

fn parse_numeric_version(raw: &str) -> Option<(u32, Option<u32>)> {
    let token = raw
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|part| !part.is_empty() && part.bytes().next().is_some_and(|b| b.is_ascii_digit()))?;
    let mut parts = token.split('.');
    let major = parts
        .next()?
        .parse::<u32>()
        .ok()
        .filter(|v| (1..=MAX_VERSION_COMPONENT).contains(v))?;
    let minor = match parts.next() {
        None | Some("") => None,
        Some(minor_str) => Some(
            minor_str
                .parse::<u32>()
                .ok()
                .filter(|&v| v <= MAX_VERSION_COMPONENT)?,
        ),
    };
    Some((major, minor))
}

/// Parses ChromeOS `osVersion` (for example `"132.0.6834.154"`).
pub fn parse_chromeos_version(os_version: &str) -> Option<OsVersion> {
    let (major, minor) = parse_numeric_version(os_version.trim())?;
    Some(OsVersion {
        platform: OsPlatform::ChromeOs,
        major,
        minor,
    })
}

/// Parses a mobile device's OS family and version from `os`, `releaseVersion`, and `type`.
pub fn parse_mobile_os_version(
    os: Option<&str>,
    release_version: Option<&str>,
    device_type: Option<&str>,
) -> Option<OsVersion> {
    let os_lower = os
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let type_lower = device_type
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let platform = if os_lower.contains("ipados") || os_lower.contains("ipad") {
        OsPlatform::IpadOs
    } else if os_lower.contains("ios") || os_lower.contains("iphone") || type_lower.contains("ios")
    {
        OsPlatform::Ios
    } else if os_lower.contains("android") || type_lower.contains("android") {
        OsPlatform::Android
    } else {
        return None;
    };
    let (major, minor) = os
        .and_then(parse_numeric_version)
        .or_else(|| release_version.and_then(parse_numeric_version))?;
    Some(OsVersion {
        platform,
        major,
        minor,
    })
}

/// Whether Google left a device's status out, so nothing shows whether the device is in use.
fn status_unstated(status: Option<&str>) -> bool {
    status
        .map(str::trim)
        .is_none_or(|status| status.is_empty() || status.eq_ignore_ascii_case("UNKNOWN"))
}

/// One ChromeOS device returned by `chromeosdevices.list`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChromeOsDevice {
    pub device_id: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub last_sync: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub platform_version: Option<String>,
    /// Current ChromeOS end-of-support timestamp (including 10-year Extended Updates opt-in),
    /// replacing deprecated `autoUpdateExpiration`:
    /// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/chromeosdevices>.
    #[serde(default)]
    pub auto_update_through: Option<String>,
    #[serde(default)]
    pub auto_update_expiration: Option<String>,
    #[serde(default)]
    pub support_end_date: Option<String>,
    #[serde(default)]
    pub org_unit_path: Option<String>,
}

impl ChromeOsDevice {
    /// Whether the device is actively managed (`ACTIVE`).
    pub fn active(&self) -> bool {
        self.status
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| s.eq_ignore_ascii_case("ACTIVE"))
    }

    /// Whether Google left the status out, which is not the same as an inactive device.
    pub fn status_unstated(&self) -> bool {
        status_unstated(self.status.as_deref())
    }

    /// Effective auto-update expiration timestamp for this ChromeOS device: prefers
    /// `autoUpdateThrough` (authoritative when non-empty), then falls back to deprecated
    /// `autoUpdateExpiration` (treating `"0"` as unset) and `supportEndDate`.
    pub fn effective_auto_update_expiration(&self) -> Option<DateTime<Utc>> {
        if let Some(raw) = self
            .auto_update_through
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return parse_auto_update_expiration(raw);
        }
        if let Some(raw) = self
            .auto_update_expiration
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "0")
        {
            return parse_auto_update_expiration(raw);
        }
        self.support_end_date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(parse_auto_update_expiration)
    }
}

/// One mobile device returned by `mobiledevices.list`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MobileDevice {
    pub resource_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub last_sync: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub release_version: Option<String>,
    #[serde(default)]
    pub build_number: Option<String>,
    #[serde(default)]
    pub security_patch_level: Option<String>,
    #[serde(rename = "type", default)]
    pub device_type: Option<String>,
}

impl MobileDevice {
    /// Whether the mobile device is actively managed (`APPROVED` or `ACTIVE`).
    pub fn active(&self) -> bool {
        self.status
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| s.eq_ignore_ascii_case("APPROVED") || s.eq_ignore_ascii_case("ACTIVE"))
    }

    /// Whether Google left the status out, which is not the same as an inactive device.
    pub fn status_unstated(&self) -> bool {
        status_unstated(self.status.as_deref())
    }
}

/// Device endpoint results from one collection run.
#[derive(Debug)]
pub struct DeviceReading {
    pub chromeos: Result<Vec<ChromeOsDevice>, SourceError>,
    pub mobile: Result<Vec<MobileDevice>, SourceError>,
}

impl DeviceReading {
    pub fn unread(error: SourceError) -> Self {
        Self {
            chromeos: Err(error),
            mobile: Err(error),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChromeOsPage {
    #[serde(default)]
    chromeosdevices: Vec<ChromeOsDevice>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MobilePage {
    #[serde(default)]
    mobiledevices: Vec<MobileDevice>,
    #[serde(default)]
    next_page_token: Option<String>,
}

impl Directory {
    /// Lists every ChromeOS device of `customer_id`, paginated until no `nextPageToken` remains.
    pub(super) async fn list_chromeos_devices(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<ChromeOsDevice>, SourceError> {
        let mut by_id: BTreeMap<String, ChromeOsDevice> = BTreeMap::new();
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let mut query: Vec<(&str, &str)> = vec![
                ("projection", "FULL"),
                ("maxResults", CHROMEOS_DEVICES_PAGE_SIZE),
                ("fields", CHROMEOS_FIELDS),
            ];
            if let Some(page_token) = &token {
                query.push(("pageToken", page_token));
            }
            let bytes = self
                .get(
                    &["customer", customer_id, "devices", "chromeos"],
                    &query,
                    authorization,
                    MAX_PAGE_BYTES,
                    deadline,
                )
                .await?
                .ok_or(SourceError::Unavailable)?;
            let page: ChromeOsPage =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            for device in page.chromeosdevices {
                let id = device.device_id.trim();
                if id.is_empty() || id.chars().any(char::is_control) {
                    return Err(SourceError::InvalidResponse);
                }
                match by_id.get(id) {
                    Some(existing) if existing != &device => {
                        return Err(SourceError::InvalidResponse);
                    }
                    Some(_) => {}
                    None => {
                        by_id.insert(id.to_owned(), device);
                    }
                }
            }
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => return Ok(by_id.into_values().collect()),
                Some(next) => {
                    if next.len() > MAX_TOKEN_LENGTH
                        || !next.bytes().all(|byte| byte.is_ascii_graphic())
                        || !seen.insert(next.clone())
                    {
                        return Err(SourceError::InvalidResponse);
                    }
                    token = Some(next);
                }
            }
        }
    }

    /// Lists every mobile device of `customer_id`, paginated until no `nextPageToken` remains.
    pub(super) async fn list_mobile_devices(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<MobileDevice>, SourceError> {
        let mut by_id: BTreeMap<String, MobileDevice> = BTreeMap::new();
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let mut query: Vec<(&str, &str)> = vec![
                ("projection", "FULL"),
                ("maxResults", MOBILE_DEVICES_PAGE_SIZE),
                ("fields", MOBILE_FIELDS),
            ];
            if let Some(page_token) = &token {
                query.push(("pageToken", page_token));
            }
            let bytes = self
                .get(
                    &["customer", customer_id, "devices", "mobile"],
                    &query,
                    authorization,
                    MAX_PAGE_BYTES,
                    deadline,
                )
                .await?
                .ok_or(SourceError::Unavailable)?;
            let page: MobilePage =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            for device in page.mobiledevices {
                let id = device.resource_id.trim();
                if id.is_empty() || id.chars().any(char::is_control) {
                    return Err(SourceError::InvalidResponse);
                }
                match by_id.get(id) {
                    Some(existing) if existing != &device => {
                        return Err(SourceError::InvalidResponse);
                    }
                    Some(_) => {}
                    None => {
                        by_id.insert(id.to_owned(), device);
                    }
                }
            }
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => return Ok(by_id.into_values().collect()),
                Some(next) => {
                    if next.len() > MAX_TOKEN_LENGTH
                        || !next.bytes().all(|byte| byte.is_ascii_graphic())
                        || !seen.insert(next.clone())
                    {
                        return Err(SourceError::InvalidResponse);
                    }
                    token = Some(next);
                }
            }
        }
    }
}

/// Operator-configured parameters for `google-workspace.chromeos-mobile-os-eol`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parameters {
    /// Supported N/N-1 vendor OS releases (`ISM-1407`, `ISM-1501`). `None` while unset.
    pub supported_os_releases: Option<Vec<SupportedRelease>>,
    /// Maximum age in days of `lastSync` telemetry (`None` while unset).
    pub max_sync_age_days: Option<u16>,
}

/// Why an active device failed the OS EOL / N-1 rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceFailureReason {
    AutoUpdateExpired {
        expired_at: DateTime<Utc>,
    },
    UnsupportedOsRelease {
        platform: OsPlatform,
        observed: String,
    },
}

/// One failing device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailingDevice {
    pub device_id: String,
    pub class: &'static str,
    pub reasons: Vec<DeviceFailureReason>,
}

/// Why an active device could not be proven compliant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceGapReason {
    MissingStatus,
    MissingAutoUpdateExpiration,
    MissingOsVersion,
    MissingLastSync,
    StaleLastSync {
        last_sync: DateTime<Utc>,
        age_days: i64,
    },
    UnconfiguredPlatformReleases(OsPlatform),
}

/// One device with stale or incomplete telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncompleteDevice {
    pub device_id: String,
    pub class: &'static str,
    pub reasons: Vec<DeviceGapReason>,
}

/// Evaluation of ChromeOS and managed mobile OS lifecycle compliance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub outcome: Outcome,
    pub active_chromeos: usize,
    pub inactive_chromeos: usize,
    pub active_mobile: usize,
    pub inactive_mobile: usize,
    pub failing: Vec<FailingDevice>,
    pub incomplete: Vec<IncompleteDevice>,
    pub missing_sync_age_setting: bool,
    pub missing_releases_platforms: Vec<OsPlatform>,
}

fn check_sync(
    last_sync: Option<&str>,
    max_sync_age_days: Option<u16>,
    now: DateTime<Utc>,
    gaps: &mut Vec<DeviceGapReason>,
) {
    match (parse_last_sync(last_sync, now), max_sync_age_days) {
        (None, _) => gaps.push(DeviceGapReason::MissingLastSync),
        (Some(ts), Some(max_days)) => {
            let max_delta = TimeDelta::days(i64::from(max_days));
            let age = now.signed_duration_since(ts);
            if age > max_delta {
                gaps.push(DeviceGapReason::StaleLastSync {
                    last_sync: ts,
                    age_days: age.num_days(),
                });
            }
        }
        (Some(_), None) => {}
    }
}

fn check_release(
    version: OsVersion,
    observed_label: &str,
    releases: Option<&[SupportedRelease]>,
    failures: &mut Vec<DeviceFailureReason>,
    gaps: &mut Vec<DeviceGapReason>,
    missing_platforms: &mut BTreeSet<OsPlatform>,
) {
    let platform_releases: Vec<SupportedRelease> = releases
        .unwrap_or_default()
        .iter()
        .copied()
        .filter(|r| r.platform == version.platform)
        .collect();
    if platform_releases.is_empty() {
        missing_platforms.insert(version.platform);
        gaps.push(DeviceGapReason::UnconfiguredPlatformReleases(
            version.platform,
        ));
    } else if !platform_releases.iter().any(|r| r.matches(version)) {
        failures.push(DeviceFailureReason::UnsupportedOsRelease {
            platform: version.platform,
            observed: observed_label.to_owned(),
        });
    }
}

/// Evaluates ChromeOS and managed mobile devices against vendor `autoUpdateExpiration`,
/// N/N-1 supported releases, and `lastSync` freshness (`ISM-1407`, `ISM-1501`).
pub fn evaluate(
    chromeos: Option<&[ChromeOsDevice]>,
    mobile: Option<&[MobileDevice]>,
    parameters: &Parameters,
    now: DateTime<Utc>,
) -> Evaluation {
    let mut active_chromeos: usize = 0;
    let mut inactive_chromeos: usize = 0;
    let mut active_mobile: usize = 0;
    let mut inactive_mobile: usize = 0;
    let mut failing = Vec::new();
    let mut incomplete = Vec::new();
    let mut missing_platforms = BTreeSet::new();

    if let Some(devices) = chromeos {
        for device in devices {
            if device.status_unstated() {
                active_chromeos = active_chromeos.saturating_add(1);
                incomplete.push(IncompleteDevice {
                    device_id: device.device_id.trim().to_owned(),
                    class: "chromeos",
                    reasons: vec![DeviceGapReason::MissingStatus],
                });
                continue;
            }
            if !device.active() {
                inactive_chromeos = inactive_chromeos.saturating_add(1);
                continue;
            }
            active_chromeos = active_chromeos.saturating_add(1);
            let mut failures = Vec::new();
            let mut gaps = Vec::new();

            match device.effective_auto_update_expiration() {
                Some(expired_at) if expired_at <= now => {
                    failures.push(DeviceFailureReason::AutoUpdateExpired { expired_at });
                }
                Some(_) => {}
                None => gaps.push(DeviceGapReason::MissingAutoUpdateExpiration),
            }

            let raw_os = device
                .os_version
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            match parse_chromeos_version(raw_os) {
                Some(version) => check_release(
                    version,
                    raw_os,
                    parameters.supported_os_releases.as_deref(),
                    &mut failures,
                    &mut gaps,
                    &mut missing_platforms,
                ),
                None => gaps.push(DeviceGapReason::MissingOsVersion),
            }

            check_sync(
                device.last_sync.as_deref(),
                parameters.max_sync_age_days,
                now,
                &mut gaps,
            );

            let id = device.device_id.trim().to_owned();
            if !failures.is_empty() {
                failing.push(FailingDevice {
                    device_id: id,
                    class: "chromeos",
                    reasons: failures,
                });
            } else if !gaps.is_empty() {
                incomplete.push(IncompleteDevice {
                    device_id: id,
                    class: "chromeos",
                    reasons: gaps,
                });
            }
        }
    }

    if let Some(devices) = mobile {
        for device in devices {
            if device.status_unstated() {
                active_mobile = active_mobile.saturating_add(1);
                incomplete.push(IncompleteDevice {
                    device_id: device.resource_id.trim().to_owned(),
                    class: "mobile",
                    reasons: vec![DeviceGapReason::MissingStatus],
                });
                continue;
            }
            if !device.active() {
                inactive_mobile = inactive_mobile.saturating_add(1);
                continue;
            }
            active_mobile = active_mobile.saturating_add(1);
            let mut failures = Vec::new();
            let mut gaps = Vec::new();

            let observed = device
                .os
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    device
                        .release_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_default();
            match parse_mobile_os_version(
                device.os.as_deref(),
                device.release_version.as_deref(),
                device.device_type.as_deref(),
            ) {
                Some(version) => check_release(
                    version,
                    observed,
                    parameters.supported_os_releases.as_deref(),
                    &mut failures,
                    &mut gaps,
                    &mut missing_platforms,
                ),
                None => gaps.push(DeviceGapReason::MissingOsVersion),
            }

            check_sync(
                device.last_sync.as_deref(),
                parameters.max_sync_age_days,
                now,
                &mut gaps,
            );

            // Always key mobile device observations by Admin SDK's unique primary `resourceId`
            // (never non-unique `deviceId`) so distinct records cannot collide on observation keys.
            let id = device.resource_id.trim().to_owned();
            if !failures.is_empty() {
                failing.push(FailingDevice {
                    device_id: id,
                    class: "mobile",
                    reasons: failures,
                });
            } else if !gaps.is_empty() {
                incomplete.push(IncompleteDevice {
                    device_id: id,
                    class: "mobile",
                    reasons: gaps,
                });
            }
        }
    }

    let total_active = active_chromeos.checked_add(active_mobile);
    let missing_sync_age_setting = parameters.max_sync_age_days.is_none();
    let missing_releases_platforms: Vec<OsPlatform> = missing_platforms.into_iter().collect();

    let outcome = if !failing.is_empty() {
        Outcome::Failed
    } else if chromeos.is_none()
        || mobile.is_none()
        || total_active.is_none_or(|n| n == 0)
        || !incomplete.is_empty()
        || missing_sync_age_setting
        || !missing_releases_platforms.is_empty()
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    Evaluation {
        outcome,
        active_chromeos,
        inactive_chromeos,
        active_mobile,
        inactive_mobile,
        failing,
        incomplete,
        missing_sync_age_setting,
        missing_releases_platforms,
    }
}

#[cfg(test)]
mod tests;
