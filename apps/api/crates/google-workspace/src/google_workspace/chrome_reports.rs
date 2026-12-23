//! Managed Chrome browser versions and installed Chrome extensions read through the Google
//! Chrome Management API v1, and the Essential Eight E8-PA rule (`ISM-1704`).
//!
//! Uses only the narrowest read-only scope (`chrome.management.reports.readonly`) via
//! `reports:countChromeVersions` and `reports:countInstalledApps`. Any installed Adobe Flash
//! Player fails unconditionally (globally end-of-life under `ISM-1704`); supported Chrome major
//! versions and flagged unsupported extension IDs remain unset until configured by an operator.

use std::collections::{BTreeMap, BTreeSet};

use reqwest::header::HeaderValue;
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;

use super::{
    Directory, MAX_BODY, MAX_TOKEN_LENGTH, Outcome, SourceError,
    chrome_policy::normalize_extension_id,
    constants::{CHROME_REPORTS_PAGE_SIZE, FLASH_PLAYER_COMPONENT_IDS},
};

const MAX_PAGE_BYTES: usize = 200 * MAX_BODY;
const MAX_CHROME_MAJOR_VERSION: u32 = 9999;

/// Deserializes a Google protobuf-JSON non-negative `int64` field, which arrives as either a
/// decimal string (for example `"42"`) or an unsigned JSON integer (`42`). Missing or `null`
/// defaults to `0`; negative or malformed values fail deserialization.
fn deserialize_non_negative_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawCount {
        Number(u64),
        Text(String),
        Null,
    }
    match Option::<RawCount>::deserialize(deserializer)? {
        None | Some(RawCount::Null) => Ok(0),
        Some(RawCount::Number(n)) => Ok(n),
        Some(RawCount::Text(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(de::Error::custom("invalid non-negative integer string"));
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| de::Error::custom("integer count out of range"))
        }
    }
}

/// One Chrome browser version count row returned by `reports:countChromeVersions`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserVersionReport {
    pub version: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub count: u64,
    #[serde(default)]
    pub system: Option<String>,
    #[serde(default)]
    pub device_os_version: Option<String>,
}

/// One installed app/extension row returned by `reports:countInstalledApps`:
/// <https://developers.google.com/chrome/management/reference/rest/v1/customers.reports/countInstalledApps>.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppReport {
    pub app_id: String,
    #[serde(default)]
    pub app_type: Option<String>,
    #[serde(default)]
    pub app_install_type: Option<String>,
    #[serde(default)]
    pub app_source: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub browser_device_count: u64,
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub os_user_count: u64,
    /// Managed Chrome user profiles with this app installed (including unmanaged/BYOD endpoints).
    #[serde(default, deserialize_with = "deserialize_non_negative_u64")]
    pub profile_count: u64,
    /// Whether Chrome reports the app as currently disabled. Still counts as installed because
    /// `ISM-1704` requires removal; surfaced in observations so operators can distinguish disabled
    /// installs from enabled ones.
    #[serde(default)]
    pub disabled: bool,
}

impl InstalledAppReport {
    /// Checked sum of browser-device, ChromeOS-user, and managed-profile install counts.
    pub fn total_installs(&self) -> Option<u64> {
        self.browser_device_count
            .checked_add(self.os_user_count)?
            .checked_add(self.profile_count)
    }

    /// Whether this record represents a Chrome browser extension, or may: a record whose type
    /// Google left out is not shown to be anything else.
    pub fn is_extension(&self) -> bool {
        self.app_type.as_deref().map(str::trim).is_none_or(|t| {
            t.is_empty()
                || t.eq_ignore_ascii_case("EXTENSION")
                || t.eq_ignore_ascii_case("APP_TYPE_UNSPECIFIED")
        })
    }

    /// Whether this installed app/extension is Adobe Flash Player (globally EOL under `ISM-1704`).
    ///
    /// Matches documented Chromium Component Updater IDs for PepperFlash (desktop and ChromeOS)
    /// even when `displayName` is omitted, paired with bounded canonical Flash display-name
    /// matching (exact product names or product name followed by a version/variant qualifier) so
    /// unrelated extensions mentioning "Flash Player" (such as blockers or guides) are not flagged.
    pub fn is_flash_player(&self) -> bool {
        let normalized_id = normalize_extension_id(&self.app_id)
            .unwrap_or_else(|| self.app_id.trim().to_ascii_lowercase());
        if FLASH_PLAYER_COMPONENT_IDS.contains(&normalized_id.as_str()) {
            return true;
        }
        let Some(raw_name) = self.display_name.as_deref() else {
            return false;
        };
        let normalized_name: String = raw_name
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        const EXACT_FLASH_NAMES: [&str; 6] = [
            "adobe flash player",
            "adobe flash",
            "pepper flash",
            "pepper flash player",
            "shockwave flash",
            "flash player",
        ];
        if EXACT_FLASH_NAMES.contains(&normalized_name.as_str()) {
            return true;
        }
        const VERSIONED_PREFIXES: [&str; 4] = [
            "adobe flash player ",
            "adobe flash ",
            "pepper flash ",
            "shockwave flash ",
        ];
        VERSIONED_PREFIXES.iter().any(|prefix| {
            normalized_name.strip_prefix(prefix).is_some_and(|rest| {
                let bytes = rest.as_bytes();
                bytes
                    .first()
                    .is_some_and(|&b| b.is_ascii_digit() || b == b'(')
                    || (bytes.first() == Some(&b'v')
                        && bytes.get(1).is_some_and(u8::is_ascii_digit))
            })
        })
    }
}

/// Complete Chrome Management report snapshot for one collection run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub browser_versions: Vec<BrowserVersionReport>,
    pub installed_apps: Vec<InstalledAppReport>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionsPage {
    #[serde(default)]
    browser_versions: Vec<BrowserVersionReport>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstalledAppsPage {
    #[serde(default)]
    installed_apps: Vec<InstalledAppReport>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// Whether `raw` is a canonical positive Chrome major version (`1..=9999`, no leading zeros) for
/// operator settings.
pub fn valid_chrome_major_version(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('0')
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed
            .parse::<u32>()
            .ok()
            .is_some_and(|v| (1..=MAX_CHROME_MAJOR_VERSION).contains(&v))
}

/// Extracts the leading Chrome major version number from a version string such as
/// `"132.0.6834.154"`.
pub fn parse_chrome_major_version(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let major_str = trimmed.split('.').next()?;
    if major_str.is_empty() || !major_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    major_str
        .parse::<u32>()
        .ok()
        .filter(|&v| (1..=MAX_CHROME_MAJOR_VERSION).contains(&v))
}

impl Directory {
    /// Lists every Chrome browser version count row, paginated until no `nextPageToken` remains.
    pub(super) async fn count_chrome_versions(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<BrowserVersionReport>, SourceError> {
        let url = self.chrome_management_report_url(customer_id, "reports:countChromeVersions");
        let mut versions = Vec::new();
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let mut query: Vec<(&str, &str)> = vec![("pageSize", CHROME_REPORTS_PAGE_SIZE)];
            if let Some(page_token) = &token {
                query.push(("pageToken", page_token));
            }
            let bytes = self
                .fetch(url.clone(), &query, authorization, MAX_PAGE_BYTES, deadline)
                .await?
                .ok_or(SourceError::Unavailable)?;
            let page: VersionsPage =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            for item in page.browser_versions {
                if item.version.trim().is_empty() || item.version.chars().any(char::is_control) {
                    return Err(SourceError::InvalidResponse);
                }
                versions.push(item);
            }
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => return Ok(versions),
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

    /// Lists every installed Chrome app/extension count row, paginated until no `nextPageToken`
    /// remains.
    pub(super) async fn count_installed_apps(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<InstalledAppReport>, SourceError> {
        let url = self.chrome_management_report_url(customer_id, "reports:countInstalledApps");
        let mut apps = Vec::new();
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let mut query: Vec<(&str, &str)> = vec![("pageSize", CHROME_REPORTS_PAGE_SIZE)];
            if let Some(page_token) = &token {
                query.push(("pageToken", page_token));
            }
            let bytes = self
                .fetch(url.clone(), &query, authorization, MAX_PAGE_BYTES, deadline)
                .await?
                .ok_or(SourceError::Unavailable)?;
            let page: InstalledAppsPage =
                serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
            for item in page.installed_apps {
                if item.app_id.trim().is_empty()
                    || item.app_id.chars().any(char::is_control)
                    || item.total_installs().is_none()
                {
                    return Err(SourceError::InvalidResponse);
                }
                apps.push(item);
            }
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => return Ok(apps),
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

    /// Collects both Chrome browser version counts and installed Chrome app/extension counts.
    pub(super) async fn collect_chrome_reports(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Snapshot, SourceError> {
        let browser_versions = self
            .count_chrome_versions(customer_id, authorization, deadline)
            .await?;
        let installed_apps = self
            .count_installed_apps(customer_id, authorization, deadline)
            .await?;
        Ok(Snapshot {
            browser_versions,
            installed_apps,
        })
    }
}

/// Operator-configured parameters for `google-workspace.chrome-browser-version-extensions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parameters {
    /// Supported Chrome major versions (the minimum value forms the supported floor). `None` while
    /// unset.
    pub supported_chrome_major_versions: Option<BTreeSet<u32>>,
    /// Operator-flagged unsupported Chrome extension IDs (`None` while unset, `Some(empty)` when
    /// confirmed none).
    pub unsupported_extension_ids: Option<BTreeSet<String>>,
}

/// One unsupported Chrome browser version entry observed on active devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedBrowser {
    pub version: String,
    pub major: u32,
    pub channel: Option<String>,
    pub system: Option<String>,
    pub count: u64,
}

/// One flagged unsupported extension or Adobe Flash Player installation observed on active
/// devices/profiles, aggregated across all `countInstalledApps` rows for the same `app_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlaggedApp {
    pub app_id: String,
    pub display_name: Option<String>,
    pub installs: u64,
    /// Subset of `installs` reported with `disabled: true` (still counts as installed under
    /// `ISM-1704`).
    pub disabled_installs: u64,
    pub flash_player: bool,
}

/// Pure evaluation of Chrome browser versions and installed Chrome extensions (`ISM-1704`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub outcome: Outcome,
    pub total_active_browsers: u64,
    pub active_app_count: usize,
    pub active_extension_count: usize,
    pub min_supported_major: Option<u32>,
    pub unsupported_browsers: Vec<UnsupportedBrowser>,
    pub unparseable_versions: Vec<String>,
    pub flagged_apps: Vec<FlaggedApp>,
    pub missing_version_floor_setting: bool,
    pub missing_unsupported_extensions_setting: bool,
    pub count_overflow: bool,
}

/// Evaluates managed Chrome browser version counts and installed extensions against the supported
/// Chrome major version floor, flagged unsupported extension IDs, and global Adobe Flash Player
/// EOL (`ISM-1704`).
pub fn evaluate(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let min_supported_major = parameters
        .supported_chrome_major_versions
        .as_ref()
        .and_then(|versions| versions.iter().copied().min());
    let missing_version_floor_setting = min_supported_major.is_none();

    let flagged_ids: Option<BTreeSet<String>> =
        parameters.unsupported_extension_ids.as_ref().map(|ids| {
            ids.iter()
                .map(|id| {
                    normalize_extension_id(id).unwrap_or_else(|| id.trim().to_ascii_lowercase())
                })
                .collect()
        });

    let mut total_active_browsers: u64 = 0;
    let mut count_overflow = false;
    let mut unsupported_browsers = Vec::new();
    let mut unparseable_versions = Vec::new();

    for entry in &snapshot.browser_versions {
        if entry.count == 0 {
            continue;
        }
        match total_active_browsers.checked_add(entry.count) {
            Some(sum) => total_active_browsers = sum,
            None => count_overflow = true,
        }
        match parse_chrome_major_version(&entry.version) {
            Some(major) => {
                if let Some(floor) = min_supported_major
                    && major < floor
                {
                    unsupported_browsers.push(UnsupportedBrowser {
                        version: entry.version.trim().to_owned(),
                        major,
                        channel: entry.channel.clone(),
                        system: entry.system.clone(),
                        count: entry.count,
                    });
                }
            }
            None => unparseable_versions.push(entry.version.trim().to_owned()),
        }
    }

    let mut active_app_ids = BTreeSet::new();
    let mut active_extension_ids = BTreeSet::new();
    let mut flagged_by_id: BTreeMap<String, FlaggedApp> = BTreeMap::new();
    for app in &snapshot.installed_apps {
        let Some(installs) = app.total_installs() else {
            count_overflow = true;
            continue;
        };
        if installs == 0 {
            continue;
        }
        let normalized_id = normalize_extension_id(&app.app_id)
            .unwrap_or_else(|| app.app_id.trim().to_ascii_lowercase());
        active_app_ids.insert(normalized_id.clone());
        if app.is_extension() {
            active_extension_ids.insert(normalized_id.clone());
        }
        let is_flash = app.is_flash_player();
        let is_flagged = flagged_ids
            .as_ref()
            .is_some_and(|set| set.contains(&normalized_id));
        if is_flash || is_flagged {
            let trimmed_name = app
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(ToOwned::to_owned);
            let row_disabled = if app.disabled { installs } else { 0 };
            match flagged_by_id.get_mut(&normalized_id) {
                Some(existing) => {
                    match existing.installs.checked_add(installs) {
                        Some(sum) => existing.installs = sum,
                        None => count_overflow = true,
                    }
                    match existing.disabled_installs.checked_add(row_disabled) {
                        Some(sum) => existing.disabled_installs = sum,
                        None => count_overflow = true,
                    }
                    existing.flash_player |= is_flash;
                    if existing.display_name.is_none() {
                        existing.display_name = trimmed_name;
                    }
                }
                None => {
                    flagged_by_id.insert(
                        normalized_id.clone(),
                        FlaggedApp {
                            app_id: normalized_id,
                            display_name: trimmed_name,
                            installs,
                            disabled_installs: row_disabled,
                            flash_player: is_flash,
                        },
                    );
                }
            }
        }
    }
    let active_app_count = active_app_ids.len();
    let active_extension_count = active_extension_ids.len();
    let flagged_apps: Vec<FlaggedApp> = flagged_by_id.into_values().collect();

    let missing_unsupported_extensions_setting =
        active_extension_count > 0 && parameters.unsupported_extension_ids.is_none();

    let outcome = if count_overflow {
        Outcome::InsufficientEvidence
    } else if !unsupported_browsers.is_empty() || !flagged_apps.is_empty() {
        Outcome::Failed
    } else if total_active_browsers == 0
        || !unparseable_versions.is_empty()
        || missing_version_floor_setting
        || missing_unsupported_extensions_setting
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    Evaluation {
        outcome,
        total_active_browsers,
        active_app_count,
        active_extension_count,
        min_supported_major,
        unsupported_browsers,
        unparseable_versions,
        flagged_apps,
        missing_version_floor_setting,
        missing_unsupported_extensions_setting,
        count_overflow,
    }
}
