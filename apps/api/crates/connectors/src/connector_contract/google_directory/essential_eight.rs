//! The Essential Eight Google Workspace rules on the connector contract:
//! 1. Managed Chrome browser policies (`ISM-1412`, `ISM-1485`, `ISM-1486`, `ISM-1585`, E8-UH)
//! 2. ChromeOS and managed mobile OS version & EOL (`ISM-1407`, `ISM-1501`, E8-PO)
//! 3. Managed Chrome browser versions and installed extensions (`ISM-1704`, E8-PA)
//!
//! Each rule is a pure function of one [`EssentialEightReading`] and its operator [`Settings`].
//! Every threshold or vendor release list that the ISM control text does not state stays unset
//! (`default: None`), leaving verdicts that depend on it as insufficient evidence until an
//! operator configures it, while unambiguous failures still fail. Every record carries its judged
//! inputs and settings and replays offline through [`JUDGES`].

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_google_workspace::{
    self as workspace, CHROME_POLICY_SCOPE, CHROME_REPORTS_SCOPE, CHROMEOS_DEVICES_SCOPE,
    EssentialEightReading, MOBILE_DEVICES_SCOPE, ORGUNIT_SCOPE, SourceError,
    chrome_policy::{self, Violation},
    chrome_reports,
    devices::{
        self, DeviceFailureReason, DeviceGapReason, OsPlatform, OsVersion, SupportedRelease,
    },
};
use serde::{Deserialize, Serialize};

use super::Run;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings, State},
};

const CHROME_POLICY_COLLECTOR_VERSION: &str = "google-chrome-policy-collector@1";
const DEVICE_EOL_COLLECTOR_VERSION: &str = "google-device-eol-collector@1";
const CHROME_REPORTS_COLLECTOR_VERSION: &str = "google-chrome-reports-collector@1";

const CHROME_POLICY_SOURCE: &str = "Google Chrome Policy API customers.policies.resolve";
const CHROMEOS_SOURCE: &str = "Google Admin SDK Directory API chromeosdevices.list";
const MOBILE_SOURCE: &str = "Google Admin SDK Directory API mobiledevices.list";
const CHROME_REPORTS_SOURCE: &str =
    "Google Chrome Management API reports:countChromeVersions and reports:countInstalledApps";

pub const CHROME_BROWSER_POLICIES: RuleIdentity = RuleIdentity {
    id: "google-workspace.chrome-browser-policies",
    version: "google-workspace.chrome-browser-policies@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[ORGUNIT_SCOPE, CHROME_POLICY_SCOPE],
    check_prefix: "google-chrome-policies",
    record_addressed: true,
    title: "Managed Chrome browser security policies enforced",
    statement: "Every Google Workspace organizational unit must enforce mandatory Chrome hardening, ad-blocking, and extension-control policies that human users cannot override.",
};

pub const CHROME_BROWSER_POLICIES_CATALOG: CatalogRule = CatalogRule {
    rule: CHROME_BROWSER_POLICIES,
    resource_scope: "Resolved Chrome browser and ChromeOS user policies for every organizational unit of the connected Google Workspace tenant.",
    how_to_fix: "Enforce mandatory Chrome policies (Safe Browsing, Site Isolation, intrusive ads blocking, default extension blocklist, and a force-installed approved ad-blocking extension, with no legacy plugin allowances or recommended-only overrides) across every organizational unit in Google Admin console under Devices, Chrome, Settings. Configure your approved ad-blocker extension IDs and any additional ASD baseline policy schemas in this test's Settings section. When evidence is insufficient, reconnect Google Workspace with the read-only OrgUnits and Chrome Policy scopes and enable the Chrome Policy API.",
    versions: &[RuleVersion {
        version: CHROME_BROWSER_POLICIES.version,
        checks: "Enumerates every organizational unit and resolves chrome.users.*, chrome.users.apps.*, chrome.users.recommended.*, and any operator-configured baseline sub-namespaces through the Chrome Policy API. Verifies mandatory enforcement of Safe Browsing, Site Isolation, intrusive ads blocking, default extension blocklist, no legacy plugin enablement, no recommended-only security policies, a force-installed operator-approved ad-blocking extension, and any additional operator-required ASD/vendor Chrome policy schemas.",
        passes_when: "Every organizational unit has mandatory Chrome policies enforcing all core hardening, ad-blocking, extension-control, and operator-required baseline schemas, with at least one operator-approved ad-blocker extension force-installed and no recommended-only security policies.",
        fails_when: "Any organizational unit omits or weakens Safe Browsing, Site Isolation, intrusive ads blocking, or default extension blocking, allows legacy plugins, sets an enforced security policy as recommended-only, omits a force-installed approved ad-blocking extension, or omits an operator-required mandatory policy schema.",
        insufficient_when: "The OrgUnits or Chrome Policy read-only scope was not granted, Google refused or could not answer, no organizational units or Chrome policies exist in the tenant, or approved ad-blocker extension IDs or required baseline schemas are unset while no other violation was found.",
    }],
};

pub const CHROMEOS_MOBILE_OS_EOL: RuleIdentity = RuleIdentity {
    id: "google-workspace.chromeos-mobile-os-eol",
    version: "google-workspace.chromeos-mobile-os-eol@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[CHROMEOS_DEVICES_SCOPE, MOBILE_DEVICES_SCOPE],
    check_prefix: "google-device-os-eol",
    record_addressed: true,
    title: "Managed ChromeOS and mobile devices run supported OS releases",
    statement: "Every active Google Workspace-managed ChromeOS device must be within its vendor auto-update expiration date, and every active managed ChromeOS and mobile device with fresh sync telemetry must run a supported N or N-1 operating system release.",
};

pub const CHROMEOS_MOBILE_OS_EOL_CATALOG: CatalogRule = CatalogRule {
    rule: CHROMEOS_MOBILE_OS_EOL,
    resource_scope: "Active managed ChromeOS devices and approved mobile devices in the connected Google Workspace tenant.",
    how_to_fix: "Replace or deprovision ChromeOS devices past their Google autoUpdateThrough / autoUpdateExpiration date and upgrade any active ChromeOS, Android, iOS, or iPadOS device running an unsupported or older-than-N-1 release. Configure the supported N/N-1 OS releases and maximum device sync age in this test's Settings section. When evidence is insufficient, reconnect Google Workspace with the read-only ChromeOS and mobile device scopes and verify devices are syncing.",
    versions: &[RuleVersion {
        version: CHROMEOS_MOBILE_OS_EOL.version,
        checks: "Reads every managed ChromeOS device and managed mobile device through the Admin SDK Directory API. Checks that active ChromeOS devices have not passed Google's vendor autoUpdateThrough date (falling back to autoUpdateExpiration and supportEndDate), that active ChromeOS and approved mobile devices run an operator-configured supported N or N-1 release for their OS platform, and that each device's lastSync timestamp is valid and within the configured freshness limit.",
        passes_when: "Both device inventories were read in full, at least one active device was judged, every active ChromeOS device has a current or future autoUpdateThrough / autoUpdateExpiration date, and every active ChromeOS and mobile device has fresh lastSync telemetry and runs a configured supported OS release.",
        fails_when: "Any active ChromeOS device is past its vendor autoUpdateThrough / autoUpdateExpiration date (even when settings are unset or the mobile inventory could not be read), or any active ChromeOS or mobile device runs an OS version outside the configured supported N/N-1 releases for its platform.",
        insufficient_when: "Either device scope was not granted, Google refused or could not answer, no active managed devices exist, an active device has blank or unparseable autoUpdateThrough / autoUpdateExpiration, OS version, or blank/future/unparseable lastSync, a device's lastSync exceeds the configured sync age, or supported OS releases or maximum sync age are unset while no failure was found.",
    }],
};

pub const CHROME_BROWSER_VERSION_EXTENSIONS: RuleIdentity = RuleIdentity {
    id: "google-workspace.chrome-browser-version-extensions",
    version: "google-workspace.chrome-browser-version-extensions@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[CHROME_REPORTS_SCOPE],
    check_prefix: "google-chrome-versions",
    record_addressed: true,
    title: "Managed Chrome browsers and extensions are vendor-supported",
    statement: "Every active managed Chrome browser must run a supported major version, and no managed Chrome browser or ChromeOS profile may run Adobe Flash Player or a flagged unsupported Chrome extension.",
};

pub const CHROME_BROWSER_VERSION_EXTENSIONS_CATALOG: CatalogRule = CatalogRule {
    rule: CHROME_BROWSER_VERSION_EXTENSIONS,
    resource_scope: "Managed Chrome browser version counts and installed Chrome extensions reported through Google Chrome Management for the connected Google Workspace tenant.",
    how_to_fix: "Upgrade managed Chrome browsers running versions below Google's supported release floor, and block or remove Adobe Flash Player and any flagged unsupported Chrome extensions in Google Admin console. Configure the supported Chrome major versions and flagged unsupported extension IDs (or confirm none) in this test's Settings section. When evidence is insufficient, reconnect Google Workspace with the read-only Chrome Management reports scope and enroll browsers in Chrome Browser Cloud Management.",
    versions: &[RuleVersion {
        version: CHROME_BROWSER_VERSION_EXTENSIONS.version,
        checks: "Reads Chrome browser version counts (reports:countChromeVersions) and installed Chrome app/extension counts across browserDeviceCount, osUserCount, and profileCount (reports:countInstalledApps) through the Chrome Management API. Checks active browser major versions against the operator-configured supported Chrome major version floor, flags any installed Adobe Flash Player unconditionally (by known Chromium component IDs and exact vendor names), and flags any active install of an operator-flagged unsupported Chrome extension ID (including disabled apps still installed on disk).",
        passes_when: "Both Chrome Management reports were read in full, at least one active managed Chrome browser was reported, every active browser meets or exceeds the configured supported Chrome major version floor, no Adobe Flash Player is installed, and no flagged unsupported Chrome extension is installed (with the unsupported extension list set or confirmed none when extensions are present).",
        fails_when: "Any active managed Chrome browser runs a major version below the configured supported floor, any active install of Adobe Flash Player is present, or any active install matches an operator-flagged unsupported Chrome extension ID.",
        insufficient_when: "The Chrome Management reports read-only scope was not granted, Google refused or could not answer, no active managed Chrome browsers were reported, a browser version cannot be parsed, the supported Chrome major versions setting is unset or empty, or installed extensions exist while the unsupported extension list is unset.",
    }],
};

/// All Essential Eight Google Workspace rules, in ranked order of ISM controls covered.
pub const RULES: [RuleIdentity; 3] = [
    CHROME_BROWSER_POLICIES,
    CHROMEOS_MOBILE_OS_EOL,
    CHROME_BROWSER_VERSION_EXTENSIONS,
];

/// Catalog entries for all Essential Eight Google Workspace rules.
pub const CATALOG: [CatalogRule; 3] = [
    CHROME_BROWSER_POLICIES_CATALOG,
    CHROMEOS_MOBILE_OS_EOL_CATALOG,
    CHROME_BROWSER_VERSION_EXTENSIONS_CATALOG,
];

// ---------------------------------------------------------------------------
// Operator test settings (all default: None — zero invented ISM numbers)
// ---------------------------------------------------------------------------

pub const AD_BLOCKER_EXTENSION_IDS: Parameter = Parameter {
    key: "ad_blocker_extension_ids",
    label: "Approved ad-blocker extensions",
    description: "32-character Chrome Web Store extension IDs of approved ad blockers that every organizational unit must force-install (ISM-1485).",
    kind: Kind::Names,
    default: None,
    valid_name: chrome_policy::valid_extension_id,
    name_hint: "32-character Chrome Web Store extension ID",
    ignore_case: true,
};

pub const REQUIRED_POLICY_SCHEMAS: Parameter = Parameter {
    key: "required_policy_schemas",
    label: "Additional required Chrome policy schemas",
    description: "Additional mandatory chrome.users.* policy schemas from your ASD/vendor browser hardening baseline required on every organizational unit (ISM-1412, ISM-1585). Confirm none if core checks suffice.",
    kind: Kind::Names,
    default: None,
    valid_name: chrome_policy::valid_policy_schema,
    name_hint: "mandatory Chrome policy schema (chrome.users.*)",
    ignore_case: false,
};

pub const SUPPORTED_OS_RELEASES: Parameter = Parameter {
    key: "supported_os_releases",
    label: "Supported OS releases (N / N-1)",
    description: "Vendor-supported latest and previous OS releases as platform:version entries such as chromeos:132, android:15, ios:18, or ipados:18 (ISM-1407, ISM-1501).",
    kind: Kind::Names,
    default: None,
    valid_name: devices::valid_supported_release,
    name_hint: "platform:version (for example chromeos:132, android:15, ios:18)",
    ignore_case: true,
};

pub const MAX_SYNC_AGE_DAYS: Parameter = Parameter {
    key: "max_sync_age_days",
    label: "Maximum device sync age",
    description: "Maximum days since a managed device's lastSync timestamp for its OS version telemetry to be accepted as current (ISM-1407, ISM-1501).",
    kind: Kind::Days,
    default: None,
    valid_name: crate::test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const SUPPORTED_CHROME_MAJOR_VERSIONS: Parameter = Parameter {
    key: "supported_chrome_major_versions",
    label: "Supported Chrome major versions",
    description: "Google-supported Chrome major version numbers (for example 131, 132); the lowest listed major version is the supported floor (ISM-1704).",
    kind: Kind::Names,
    default: None,
    valid_name: chrome_reports::valid_chrome_major_version,
    name_hint: "Chrome major version number (for example 132)",
    ignore_case: false,
};

pub const UNSUPPORTED_EXTENSION_IDS: Parameter = Parameter {
    key: "unsupported_extension_ids",
    label: "Unsupported Chrome extensions",
    description: "32-character Chrome Web Store extension IDs flagged as vendor-unsupported that must not be installed on any managed browser (ISM-1704). Confirm none when no installed extensions are unsupported.",
    kind: Kind::Names,
    default: None,
    valid_name: chrome_policy::valid_extension_id,
    name_hint: "32-character Chrome Web Store extension ID",
    ignore_case: true,
};

pub const PARAMETERS: [RuleParameters; 3] = [
    RuleParameters {
        rule_id: CHROME_BROWSER_POLICIES.id,
        parameters: &[AD_BLOCKER_EXTENSION_IDS, REQUIRED_POLICY_SCHEMAS],
    },
    RuleParameters {
        rule_id: CHROMEOS_MOBILE_OS_EOL.id,
        parameters: &[SUPPORTED_OS_RELEASES, MAX_SYNC_AGE_DAYS],
    },
    RuleParameters {
        rule_id: CHROME_BROWSER_VERSION_EXTENSIONS.id,
        parameters: &[SUPPORTED_CHROME_MAJOR_VERSIONS, UNSUPPORTED_EXTENSION_IDS],
    },
];

pub const JUDGES: [Judge; 3] = [
    Judge {
        rule_id: CHROME_BROWSER_POLICIES.id,
        rule_version: CHROME_BROWSER_POLICIES.version,
        judge: judge_chrome_policies,
    },
    Judge {
        rule_id: CHROMEOS_MOBILE_OS_EOL.id,
        rule_version: CHROMEOS_MOBILE_OS_EOL.version,
        judge: judge_device_os_eol,
    },
    Judge {
        rule_id: CHROME_BROWSER_VERSION_EXTENSIONS.id,
        rule_version: CHROME_BROWSER_VERSION_EXTENSIONS.version,
        judge: judge_chrome_reports,
    },
];

/// Settings for the three Essential Eight Google Workspace tests in one run.
pub struct EssentialEightTestSettings {
    pub chrome_policies: Settings,
    pub device_os_eol: Settings,
    pub chrome_reports: Settings,
}

impl EssentialEightTestSettings {
    pub fn defaults() -> Self {
        Self {
            chrome_policies: Settings::defaults(PARAMETERS[0].parameters),
            device_os_eol: Settings::defaults(PARAMETERS[1].parameters),
            chrome_reports: Settings::defaults(PARAMETERS[2].parameters),
        }
    }
}

// ---------------------------------------------------------------------------
// Recorded judged inputs and offline replay judges
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChromePolicyInputs {
    /// Sorted, strictly unique mandatory Chrome policy schema names recorded once and referenced
    /// by index from `org_units`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    schemas: Vec<String>,
    /// Sorted, strictly unique lowercase 32-character force-installed Chrome extension IDs
    /// recorded once and referenced by index from `org_units`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extensions: Vec<String>,
    org_units: Vec<RecordedOuPolicies>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedOuPolicies {
    org_unit_id: String,
    org_unit_path: String,
    resolved_policy_count: usize,
    core_compliant: bool,
    /// Strictly sorted unique indices into `ChromePolicyInputs::extensions`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    force_installed_extensions: Vec<usize>,
    /// Strictly sorted unique indices into `ChromePolicyInputs::schemas`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mandatory_schemas: Vec<usize>,
}

fn strictly_sorted_unique(items: &[String]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn strictly_sorted_unique_indices(items: &[usize]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

impl ChromePolicyInputs {
    fn consistent(&self) -> bool {
        if !strictly_sorted_unique(&self.schemas)
            || self
                .schemas
                .iter()
                .any(|schema| !chrome_policy::valid_policy_schema(schema))
        {
            return false;
        }
        if !strictly_sorted_unique(&self.extensions)
            || self
                .extensions
                .iter()
                .any(|id| !chrome_policy::valid_extension_id(id) || *id != id.to_ascii_lowercase())
        {
            return false;
        }
        let mut seen_ous = BTreeSet::new();
        let mut used_schemas = vec![false; self.schemas.len()];
        let mut used_extensions = vec![false; self.extensions.len()];
        let mut total_policies: usize = 0;
        for ou in &self.org_units {
            if ou.org_unit_id.is_empty()
                || ou.org_unit_path.is_empty()
                || !seen_ous.insert(ou.org_unit_id.as_str())
            {
                return false;
            }
            let Some(sum) = total_policies.checked_add(ou.resolved_policy_count) else {
                return false;
            };
            total_policies = sum;
            if ou.core_compliant && ou.resolved_policy_count == 0 {
                return false;
            }
            if !strictly_sorted_unique_indices(&ou.force_installed_extensions) {
                return false;
            }
            for &idx in &ou.force_installed_extensions {
                let Some(used) = used_extensions.get_mut(idx) else {
                    return false;
                };
                *used = true;
            }
            if !strictly_sorted_unique_indices(&ou.mandatory_schemas)
                || ou.mandatory_schemas.len() > ou.resolved_policy_count
            {
                return false;
            }
            for &idx in &ou.mandatory_schemas {
                let Some(used) = used_schemas.get_mut(idx) else {
                    return false;
                };
                *used = true;
            }
        }
        used_schemas.into_iter().all(|used| used) && used_extensions.into_iter().all(|used| used)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedOsVersion {
    platform: OsPlatform,
    major: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minor: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceOsInputs {
    chromeos_read: bool,
    mobile_read: bool,
    active_chromeos: usize,
    active_mobile: usize,
    expired_chromeos: usize,
    missing_telemetry: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_last_sync: Option<DateTime<Utc>>,
    observed_versions: Vec<RecordedOsVersion>,
}

impl DeviceOsInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        let Some(total_active) = self.active_chromeos.checked_add(self.active_mobile) else {
            return false;
        };
        if !self.chromeos_read && (self.active_chromeos > 0 || self.expired_chromeos > 0) {
            return false;
        }
        if !self.mobile_read && self.active_mobile > 0 {
            return false;
        }
        if self.expired_chromeos > self.active_chromeos
            || self.missing_telemetry > total_active
            || self.observed_versions.len() > total_active
        {
            return false;
        }
        if total_active == 0 && self.oldest_last_sync.is_some() {
            return false;
        }
        if self.oldest_last_sync.is_some_and(|ts| ts > finished_at) {
            return false;
        }
        if total_active > 0
            && self.missing_telemetry == 0
            && (self.oldest_last_sync.is_none() || self.observed_versions.is_empty())
        {
            return false;
        }
        if self.active_chromeos > 0
            && self.missing_telemetry == 0
            && !self
                .observed_versions
                .iter()
                .any(|v| v.platform == OsPlatform::ChromeOs)
        {
            return false;
        }
        if self.active_mobile > 0
            && self.missing_telemetry == 0
            && !self
                .observed_versions
                .iter()
                .any(|v| v.platform != OsPlatform::ChromeOs)
        {
            return false;
        }
        self.observed_versions
            .windows(2)
            .all(|pair| pair[0] < pair[1])
            && self
                .observed_versions
                .iter()
                .all(|v| (1..=9999).contains(&v.major) && v.minor.is_none_or(|m| m <= 9999))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChromeReportsInputs {
    read: bool,
    total_active_browsers: u64,
    observed_majors: Vec<u32>,
    unparseable_versions: usize,
    active_app_count: usize,
    active_extension_count: usize,
    /// Strictly sorted unique active Chrome extension IDs matching `unsupported_extension_ids`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    matched_unsupported_extensions: Vec<String>,
    flash_player_apps: usize,
    count_overflow: bool,
}

impl ChromeReportsInputs {
    fn unread() -> Self {
        Self {
            read: false,
            total_active_browsers: 0,
            observed_majors: Vec::new(),
            unparseable_versions: 0,
            active_app_count: 0,
            active_extension_count: 0,
            matched_unsupported_extensions: Vec::new(),
            flash_player_apps: 0,
            count_overflow: false,
        }
    }

    fn consistent(&self, settings: &Settings) -> bool {
        if !self.read {
            return self.total_active_browsers == 0
                && self.observed_majors.is_empty()
                && self.unparseable_versions == 0
                && self.active_app_count == 0
                && self.active_extension_count == 0
                && self.matched_unsupported_extensions.is_empty()
                && self.flash_player_apps == 0
                && !self.count_overflow;
        }
        if !self
            .observed_majors
            .windows(2)
            .all(|pair| pair[0] < pair[1])
            || self
                .observed_majors
                .iter()
                .any(|major| !(1..=9999).contains(major))
        {
            return false;
        }
        if !self.count_overflow && (self.observed_majors.len() as u64) > self.total_active_browsers
        {
            return false;
        }
        if self.total_active_browsers > 0
            && self.unparseable_versions == 0
            && !self.count_overflow
            && self.observed_majors.is_empty()
        {
            return false;
        }
        if !strictly_sorted_unique(&self.matched_unsupported_extensions)
            || self
                .matched_unsupported_extensions
                .iter()
                .any(|id| !chrome_policy::valid_extension_id(id) || *id != id.to_ascii_lowercase())
        {
            return false;
        }
        let configured_unsupported = listed(settings, UNSUPPORTED_EXTENSION_IDS.key);
        if !self.matched_unsupported_extensions.is_empty() {
            let Some(configured) = configured_unsupported.as_deref() else {
                return false;
            };
            if self
                .matched_unsupported_extensions
                .iter()
                .any(|id| !configured.contains(id))
            {
                return false;
            }
        }
        self.active_extension_count <= self.active_app_count
            && self.matched_unsupported_extensions.len() <= self.active_app_count
            && self.flash_player_apps <= self.active_app_count
    }
}

fn listed(settings: &Settings, key: &str) -> Option<Vec<String>> {
    match settings.get(key).map(|setting| &setting.state) {
        Some(State::Unset) | None => None,
        Some(_) => settings.names(key),
    }
}

fn chrome_policy_outcome(inputs: &ChromePolicyInputs, settings: &Settings) -> Outcome {
    let total_policies: usize = inputs.org_units.iter().fold(0usize, |acc, ou| {
        acc.saturating_add(ou.resolved_policy_count)
    });
    if inputs.org_units.is_empty() || total_policies == 0 {
        return Outcome::InsufficientEvidence;
    }
    let ad_blockers = listed(settings, AD_BLOCKER_EXTENSION_IDS.key);
    let required_schemas = listed(settings, REQUIRED_POLICY_SCHEMAS.key);
    let active_ad_blockers = ad_blockers.as_deref().filter(|ids| !ids.is_empty());

    let approved_indices: Option<Vec<usize>> = active_ad_blockers.map(|approved| {
        approved
            .iter()
            .filter_map(|id| inputs.extensions.binary_search(id).ok())
            .collect()
    });
    let required_indices: Option<Vec<Option<usize>>> = required_schemas.as_deref().map(|req| {
        req.iter()
            .map(|schema| inputs.schemas.binary_search(schema).ok())
            .collect()
    });

    let any_fail = inputs.org_units.iter().any(|ou| {
        if !ou.core_compliant {
            return true;
        }
        if let Some(approved) = approved_indices.as_deref()
            && !approved
                .iter()
                .any(|idx| ou.force_installed_extensions.binary_search(idx).is_ok())
        {
            return true;
        }
        if let Some(required) = required_indices.as_deref()
            && required.iter().any(|maybe_idx| {
                maybe_idx.is_none_or(|idx| ou.mandatory_schemas.binary_search(&idx).is_err())
            })
        {
            return true;
        }
        false
    });
    if any_fail {
        Outcome::Failed
    } else if active_ad_blockers.is_none() || required_schemas.is_none() {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn device_os_outcome(
    inputs: &DeviceOsInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let releases: Option<Vec<SupportedRelease>> =
        listed(settings, SUPPORTED_OS_RELEASES.key).map(|names| {
            names
                .iter()
                .filter_map(|name| devices::parse_supported_release(name))
                .collect()
        });
    let max_sync_age_days = settings.days(MAX_SYNC_AGE_DAYS.key);

    let mut any_unsupported = false;
    let mut any_unconfigured_platform = false;
    for observed in &inputs.observed_versions {
        let matching_platform: Vec<SupportedRelease> = releases
            .as_deref()
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(|r| r.platform == observed.platform)
            .collect();
        if matching_platform.is_empty() {
            any_unconfigured_platform = true;
        } else {
            let version = OsVersion {
                platform: observed.platform,
                major: observed.major,
                minor: observed.minor,
            };
            if !matching_platform.iter().any(|r| r.matches(version)) {
                any_unsupported = true;
            }
        }
    }

    let stale_sync = match (inputs.oldest_last_sync, max_sync_age_days) {
        (Some(oldest), Some(max_days)) => {
            finished_at.signed_duration_since(oldest) > TimeDelta::days(i64::from(max_days))
        }
        _ => false,
    };
    let total_active = inputs
        .active_chromeos
        .checked_add(inputs.active_mobile)
        .unwrap_or(0);

    if inputs.expired_chromeos > 0 || any_unsupported {
        Outcome::Failed
    } else if !inputs.chromeos_read
        || !inputs.mobile_read
        || total_active == 0
        || inputs.missing_telemetry > 0
        || stale_sync
        || max_sync_age_days.is_none()
        || any_unconfigured_platform
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn chrome_reports_outcome(inputs: &ChromeReportsInputs, settings: &Settings) -> Outcome {
    if !inputs.read || inputs.count_overflow {
        return Outcome::InsufficientEvidence;
    }
    let min_supported = listed(settings, SUPPORTED_CHROME_MAJOR_VERSIONS.key)
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s.parse::<u32>().ok())
        .min();
    let unsupported_exts = listed(settings, UNSUPPORTED_EXTENSION_IDS.key);

    let any_old_browser = min_supported
        .is_some_and(|floor| inputs.observed_majors.iter().any(|&major| major < floor));
    let any_flagged_ext = unsupported_exts.as_deref().is_some_and(|flagged| {
        flagged.iter().any(|id| {
            inputs
                .matched_unsupported_extensions
                .binary_search(id)
                .is_ok()
        })
    });

    if any_old_browser || any_flagged_ext || inputs.flash_player_apps > 0 {
        Outcome::Failed
    } else if inputs.total_active_browsers == 0
        || inputs.unparseable_versions > 0
        || min_supported.is_none()
        || (inputs.active_extension_count > 0 && unsupported_exts.is_none())
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_chrome_policies(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[0].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<ChromePolicyInputs>(judged.judged.clone())
        .ok()
        .filter(ChromePolicyInputs::consistent)?;
    Some(chrome_policy_outcome(&inputs, &judged.settings))
}

fn judge_device_os_eol(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[1].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(device_os_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

fn judge_chrome_reports(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[2].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<ChromeReportsInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(&judged.settings))?;
    Some(chrome_reports_outcome(&inputs, &judged.settings))
}

// ---------------------------------------------------------------------------
// CheckResult builders
// ---------------------------------------------------------------------------

fn evaluated(outcome: workspace::Outcome) -> Outcome {
    match outcome {
        workspace::Outcome::Passed => Outcome::Passed,
        workspace::Outcome::Failed => Outcome::Failed,
        workspace::Outcome::InsufficientEvidence => Outcome::InsufficientEvidence,
    }
}

/// Maps Google Workspace source errors to coverage reasons for Essential Eight checks:
/// expired/revoked credentials (`Authentication`: 401 / `invalid_grant`) classify as
/// `SourceUnavailable`, strictly separate from missing OAuth scopes (`ScopeDenied`: 403 /
/// `insufficientPermissions` -> `MissingPermission`).
fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::Authentication
        | SourceError::Configuration
        | SourceError::Unavailable
        | SourceError::InvalidResponse => CoverageReason::SourceUnavailable,
    }
}

fn make_collection(
    run: &Run<'_>,
    rule: RuleIdentity,
    collector_version: &'static str,
    coverage: Coverage,
) -> Collection {
    Collection {
        rule,
        target: Target {
            id: run.customer.to_owned(),
            name: format!("Google Workspace {}", run.customer),
        },
        run: CollectionRun {
            requested_scope: vec![run.customer.to_owned()],
            window_from: None,
            as_of: run.finished_at,
            collector_version,
            started_at: run.started_at,
            finished_at: run.finished_at,
        },
        coverage,
    }
}

fn obs(run: &Run<'_>, key: String, label: &str, detail: String, source: String) -> Observation {
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source,
        observed_at: run.finished_at,
    }
}

/// Strictly distinguishes expired/revoked OAuth tokens (`Authentication`) from missing scopes
/// (`ScopeDenied`), rate limits, and source outages.
fn evidence_gap(run: &Run<'_>, key: &str, scopes: &[&str], error: SourceError) -> Observation {
    let missing: Vec<&str> = scopes
        .iter()
        .copied()
        .filter(|scope| !run.granted.iter().any(|granted| granted == scope))
        .collect();
    let detail = match error {
        SourceError::Authentication => "Google rejected the OAuth access token (expired or revoked credential). Reconnect Google Workspace and run the check again.".to_owned(),
        SourceError::ScopeDenied if !missing.is_empty() => format!(
            "This connection was not granted {}. Reconnect Google Workspace, approve every requested read-only scope and run the check again.",
            missing.join(" and ")
        ),
        SourceError::ScopeDenied => format!(
            "Google refused access although {} was granted. Confirm the consenting administrator has permission and the required Google API is enabled in the OAuth client's Google Cloud project, then run the check again.",
            scopes.join(" and ")
        ),
        SourceError::RateLimited => {
            "Google rate limited the request before the listing could finish. Run the check again."
                .to_owned()
        }
        SourceError::Configuration | SourceError::Unavailable | SourceError::InvalidResponse => {
            format!("Google could not be read in full: {error}.")
        }
    };
    obs(
        run,
        key.to_owned(),
        "Evidence gap",
        detail,
        "Open Compliance Google Workspace connection".to_owned(),
    )
}

fn setting_missing(run: &Run<'_>, detail: String) -> Observation {
    obs(
        run,
        "setting-missing".to_owned(),
        "Setting not set",
        detail,
        "Open Compliance test settings".to_owned(),
    )
}

const TRIM_PREFIXES: [&str; 6] = [
    "ou-violation-",
    "device-fail-",
    "device-gap-",
    "browser-unsupported-",
    "app-flagged-",
    "version-unparseable-",
];

fn within_export(run: &Run<'_>, result: CheckResult) -> CheckResult {
    if portable::fits(run.workspace, &result) {
        return result;
    }
    let trimmable: Vec<usize> = result
        .observations()
        .iter()
        .enumerate()
        .filter(|(_, fact)| {
            TRIM_PREFIXES
                .iter()
                .any(|prefix| fact.key.starts_with(prefix))
        })
        .map(|(index, _)| index)
        .collect();
    let keeping = |kept: usize| {
        let omitted: BTreeSet<usize> = trimmable[kept..].iter().copied().collect();
        let mut trimmed = result.clone();
        trimmed.observations = result
            .observations
            .iter()
            .enumerate()
            .filter(|(index, _)| !omitted.contains(index))
            .map(|(_, fact)| fact.clone())
            .collect();
        if !omitted.is_empty() {
            let count = omitted.len();
            let noun = if count == 1 { "finding" } else { "findings" };
            trimmed.observations.push(obs(
                run,
                "items-not-listed".to_owned(),
                "Not listed",
                format!("{count} additional {noun} omitted so the record fits in one export."),
                "Open Compliance Google Workspace connection".to_owned(),
            ));
            trimmed
                .observations
                .sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        }
        trimmed
    };
    let (mut low, mut high) = (0, trimmable.len());
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(run.workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}

fn format_violation(violation: &Violation) -> String {
    match violation {
        Violation::SafeBrowsingNotEnforced => {
            "Safe Browsing is not enforced as a mandatory policy (ISM-1412)".to_owned()
        }
        Violation::SiteIsolationNotEnforced => {
            "Site Isolation (SitePerProcess) is not enforced as a mandatory policy (ISM-1412)"
                .to_owned()
        }
        Violation::IntrusiveAdsNotBlocked => {
            "Intrusive web advertisements are not blocked as a mandatory policy (ISM-1485)"
                .to_owned()
        }
        Violation::LegacyPluginsPermitted => {
            "Legacy plugin execution is permitted (ISM-1486)".to_owned()
        }
        Violation::ExtensionBlocklistNotEnforced => {
            "Unapproved extensions are not blocked by default (ISM-1486)".to_owned()
        }
        Violation::AdBlockerNotForceInstalled => {
            "No approved ad-blocking extension is force-installed (ISM-1485)".to_owned()
        }
        Violation::RecommendedOnlyPolicy(schema) => {
            format!(
                "Policy {schema} is set as recommended-only and can be changed by users (ISM-1585)"
            )
        }
        Violation::MissingRequiredSchema(schema) => {
            format!("Required baseline schema {schema} is not enforced as mandatory (ISM-1412)")
        }
    }
}

fn chrome_policies_result(
    run: &Run<'_>,
    reading: &EssentialEightReading,
    settings: &Settings,
) -> CheckResult {
    let customer = run.customer;
    let snapshot = match &reading.chrome_policies {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let inputs = ChromePolicyInputs {
                schemas: Vec::new(),
                extensions: Vec::new(),
                org_units: Vec::new(),
            };
            return CheckResult::new(
                make_collection(
                    run,
                    CHROME_BROWSER_POLICIES,
                    CHROME_POLICY_COLLECTOR_VERSION,
                    Coverage::interrupted(false, coverage_reason(*error)),
                ),
                Outcome::InsufficientEvidence,
                vec![evidence_gap(
                    run,
                    "evidence-gap",
                    CHROME_BROWSER_POLICIES.permissions,
                    *error,
                )],
                format!(
                    "Managed Chrome browser policies of Google Workspace {customer} could not be judged."
                ),
            )
            .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
            .with_settings(settings.clone());
        }
    };

    let params = chrome_policy::Parameters {
        ad_blocker_extension_ids: listed(settings, AD_BLOCKER_EXTENSION_IDS.key)
            .map(|ids| ids.into_iter().collect()),
        required_policy_schemas: listed(settings, REQUIRED_POLICY_SCHEMAS.key)
            .map(|schemas| schemas.into_iter().collect()),
    };
    let evaluation = chrome_policy::evaluate(snapshot, &params);
    // Compute per-OU core compliance (without operator settings) for offline replay.
    let core_eval = chrome_policy::evaluate(snapshot, &chrome_policy::Parameters::default());
    let core_non_compliant: BTreeSet<&str> = core_eval
        .non_compliant_ous
        .iter()
        .map(|ou| ou.org_unit_id.as_str())
        .collect();

    let mut all_schemas = BTreeSet::new();
    let mut all_extensions = BTreeSet::new();
    let mut per_ou: Vec<(BTreeSet<String>, BTreeSet<String>)> =
        Vec::with_capacity(snapshot.org_units.len());
    for ou in &snapshot.org_units {
        let mut mandatory_schemas = BTreeSet::new();
        for policy in &ou.policies {
            if chrome_policy::valid_policy_schema(&policy.policy_schema)
                && !chrome_policy::is_recommended_policy(policy)
            {
                all_schemas.insert(policy.policy_schema.clone());
                mandatory_schemas.insert(policy.policy_schema.clone());
            }
        }
        let forced = chrome_policy::forced_extensions(&ou.policies);
        for ext in &forced {
            all_extensions.insert(ext.clone());
        }
        per_ou.push((mandatory_schemas, forced));
    }
    let schemas: Vec<String> = all_schemas.into_iter().collect();
    let extensions: Vec<String> = all_extensions.into_iter().collect();
    let recorded_ous: Vec<RecordedOuPolicies> = snapshot
        .org_units
        .iter()
        .zip(per_ou)
        .map(|(ou, (mandatory_schemas, forced))| {
            let schema_indices: Vec<usize> = mandatory_schemas
                .iter()
                .filter_map(|schema| schemas.binary_search(schema).ok())
                .collect();
            let ext_indices: Vec<usize> = forced
                .iter()
                .filter_map(|ext| extensions.binary_search(ext).ok())
                .collect();
            RecordedOuPolicies {
                org_unit_id: ou.org_unit.org_unit_id.clone(),
                org_unit_path: ou.org_unit.org_unit_path.clone(),
                resolved_policy_count: ou.policies.len(),
                core_compliant: !ou.policies.is_empty()
                    && !core_non_compliant.contains(ou.org_unit.org_unit_id.as_str()),
                force_installed_extensions: ext_indices,
                mandatory_schemas: schema_indices,
            }
        })
        .collect();
    let inputs = ChromePolicyInputs {
        schemas,
        extensions,
        org_units: recorded_ous,
    };

    let mut facts = vec![obs(
        run,
        "summary".to_owned(),
        "Managed Chrome browser policies",
        format!(
            "{} organizational units inspected ({} resolved policies); {} compliant, {} non-compliant.",
            evaluation.org_units_evaluated,
            evaluation.resolved_policy_count,
            evaluation.compliant_ous.len(),
            evaluation.non_compliant_ous.len(),
        ),
        CHROME_POLICY_SOURCE.to_owned(),
    )];
    if evaluation.org_units_evaluated == 0 || evaluation.resolved_policy_count == 0 {
        facts.push(obs(
            run,
            "evidence-gap-cbcm".to_owned(),
            "Evidence gap",
            "No managed Chrome policies were resolved for any organizational unit. Confirm Chrome Browser Cloud Management is enabled and policies are configured.".to_owned(),
            CHROME_POLICY_SOURCE.to_owned(),
        ));
    }
    for ou in &evaluation.non_compliant_ous {
        let reasons: Vec<String> = ou.violations.iter().map(format_violation).collect();
        facts.push(obs(
            run,
            format!("ou-violation-{}", ou.org_unit_id),
            "Non-compliant organizational unit",
            format!(
                "OU {} ({}): {}.",
                ou.org_unit_path,
                ou.org_unit_id,
                reasons.join("; ")
            ),
            format!("{CHROME_POLICY_SOURCE}, orgunits/{}", ou.org_unit_id),
        ));
    }
    let mut coverage = Coverage::complete();
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if evaluation.outcome == workspace::Outcome::InsufficientEvidence
        && evaluation.org_units_evaluated > 0
        && evaluation.resolved_policy_count > 0
        && (evaluation.missing_ad_blocker_setting || evaluation.missing_required_schemas_setting)
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        let mut missing = Vec::new();
        if evaluation.missing_ad_blocker_setting {
            missing.push(AD_BLOCKER_EXTENSION_IDS.label);
            blocking_settings.push(AD_BLOCKER_EXTENSION_IDS.key);
        }
        if evaluation.missing_required_schemas_setting {
            missing.push(REQUIRED_POLICY_SCHEMAS.label);
            blocking_settings.push(REQUIRED_POLICY_SCHEMAS.key);
        }
        facts.push(setting_missing(
            run,
            format!(
                "{} must be configured on this test's page before Chrome browser policy compliance can pass.",
                missing.join(" and ")
            ),
        ));
    }

    let result = CheckResult::new(
        make_collection(
            run,
            CHROME_BROWSER_POLICIES,
            CHROME_POLICY_COLLECTOR_VERSION,
            coverage,
        ),
        evaluated(evaluation.outcome),
        facts,
        format!(
            "Managed Chrome browser policies across {} organizational units of Google Workspace {customer}.",
            evaluation.org_units_evaluated
        ),
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());
    within_export(run, result)
}

fn device_os_eol_result(
    run: &Run<'_>,
    reading: &EssentialEightReading,
    settings: &Settings,
) -> CheckResult {
    let customer = run.customer;
    let chromeos_read = reading.devices.chromeos.is_ok();
    let mobile_read = reading.devices.mobile.is_ok();
    let mut coverage = Coverage::complete();
    let mut facts = Vec::new();
    if let Err(error) = &reading.devices.chromeos {
        coverage = coverage.and(mobile_read, coverage_reason(*error));
        facts.push(evidence_gap(
            run,
            "evidence-gap-chromeos",
            &[CHROMEOS_DEVICES_SCOPE],
            *error,
        ));
    }
    if let Err(error) = &reading.devices.mobile {
        coverage = coverage.and(chromeos_read, coverage_reason(*error));
        facts.push(evidence_gap(
            run,
            "evidence-gap-mobile",
            &[MOBILE_DEVICES_SCOPE],
            *error,
        ));
    }

    let params = devices::Parameters {
        supported_os_releases: listed(settings, SUPPORTED_OS_RELEASES.key).map(|names| {
            names
                .iter()
                .filter_map(|name| devices::parse_supported_release(name))
                .collect()
        }),
        max_sync_age_days: settings.days(MAX_SYNC_AGE_DAYS.key),
    };
    let evaluation = devices::evaluate(
        reading.devices.chromeos.as_deref().ok(),
        reading.devices.mobile.as_deref().ok(),
        &params,
        run.finished_at,
    );

    // Build compact, O(distinct OS versions) judged inputs for offline replay.
    let mut expired_chromeos: usize = 0;
    let mut missing_telemetry: usize = 0;
    let mut oldest_last_sync: Option<DateTime<Utc>> = None;
    let mut observed_versions = BTreeSet::new();
    let mut record_sync = |raw: Option<&str>| -> bool {
        if let Some(ts) = devices::parse_last_sync(raw, run.finished_at) {
            oldest_last_sync = Some(oldest_last_sync.map_or(ts, |prev| prev.min(ts)));
            true
        } else {
            false
        }
    };

    if let Ok(list) = &reading.devices.chromeos {
        for device in list.iter().filter(|d| d.active()) {
            let mut missing_any = false;
            match device.effective_auto_update_expiration() {
                Some(exp) if exp <= run.finished_at => {
                    expired_chromeos = expired_chromeos.saturating_add(1);
                }
                Some(_) => {}
                None => missing_any = true,
            }
            match device
                .os_version
                .as_deref()
                .and_then(devices::parse_chromeos_version)
            {
                Some(ver) => {
                    observed_versions.insert(RecordedOsVersion {
                        platform: ver.platform,
                        major: ver.major,
                        minor: ver.minor,
                    });
                }
                None => missing_any = true,
            }
            if !record_sync(device.last_sync.as_deref()) {
                missing_any = true;
            }
            if missing_any {
                missing_telemetry = missing_telemetry.saturating_add(1);
            }
        }
    }
    if let Ok(list) = &reading.devices.mobile {
        for device in list.iter().filter(|d| d.active()) {
            let mut missing_any = false;
            match devices::parse_mobile_os_version(
                device.os.as_deref(),
                device.release_version.as_deref(),
                device.device_type.as_deref(),
            ) {
                Some(ver) => {
                    observed_versions.insert(RecordedOsVersion {
                        platform: ver.platform,
                        major: ver.major,
                        minor: ver.minor,
                    });
                }
                None => missing_any = true,
            }
            if !record_sync(device.last_sync.as_deref()) {
                missing_any = true;
            }
            if missing_any {
                missing_telemetry = missing_telemetry.saturating_add(1);
            }
        }
    }

    let inputs = DeviceOsInputs {
        chromeos_read,
        mobile_read,
        active_chromeos: evaluation.active_chromeos,
        active_mobile: evaluation.active_mobile,
        expired_chromeos,
        missing_telemetry,
        oldest_last_sync,
        observed_versions: observed_versions.into_iter().collect(),
    };

    facts.push(obs(
        run,
        "summary".to_owned(),
        "Managed ChromeOS and mobile devices",
        format!(
            "{} active ChromeOS ({} inactive) and {} active mobile ({} inactive) devices inspected; {} failing, {} with stale or incomplete telemetry.",
            evaluation.active_chromeos,
            evaluation.inactive_chromeos,
            evaluation.active_mobile,
            evaluation.inactive_mobile,
            evaluation.failing.len(),
            evaluation.incomplete.len(),
        ),
        format!("{CHROMEOS_SOURCE}; {MOBILE_SOURCE}"),
    ));
    for device in &evaluation.failing {
        let reasons: Vec<String> = device
            .reasons
            .iter()
            .map(|r| match r {
                DeviceFailureReason::AutoUpdateExpired { expired_at } => format!(
                    "autoUpdateThrough/autoUpdateExpiration passed on {} (ISM-1501)",
                    expired_at.format("%-d %b %Y")
                ),
                DeviceFailureReason::UnsupportedOsRelease { platform, observed } => format!(
                    "{platform} OS version '{observed}' is outside configured supported N/N-1 releases (ISM-1407, ISM-1501)"
                ),
            })
            .collect();
        let source = if device.class == "chromeos" {
            CHROMEOS_SOURCE
        } else {
            MOBILE_SOURCE
        };
        facts.push(obs(
            run,
            format!("device-fail-{}-{}", device.class, device.device_id),
            "Unsupported or expired device OS",
            format!(
                "{} device {}: {}.",
                device.class,
                device.device_id,
                reasons.join("; ")
            ),
            format!("{source}, device {}", device.device_id),
        ));
    }
    for device in &evaluation.incomplete {
        let reasons: Vec<String> = device
            .reasons
            .iter()
            .map(|r| match r {
                DeviceGapReason::MissingAutoUpdateExpiration => {
                    "blank or unparseable autoUpdateThrough/autoUpdateExpiration".to_owned()
                }
                DeviceGapReason::MissingOsVersion => "blank or unparseable OS version".to_owned(),
                DeviceGapReason::MissingLastSync => {
                    "blank, future, or unparseable lastSync".to_owned()
                }
                DeviceGapReason::StaleLastSync {
                    last_sync,
                    age_days,
                } => format!(
                    "lastSync {} is {age_days} days old",
                    last_sync.format("%-d %b %Y")
                ),
                DeviceGapReason::UnconfiguredPlatformReleases(platform) => {
                    format!("no supported OS releases configured for {platform}")
                }
            })
            .collect();
        let source = if device.class == "chromeos" {
            CHROMEOS_SOURCE
        } else {
            MOBILE_SOURCE
        };
        facts.push(obs(
            run,
            format!("device-gap-{}-{}", device.class, device.device_id),
            "Device telemetry gap",
            format!(
                "{} device {}: {}.",
                device.class,
                device.device_id,
                reasons.join("; ")
            ),
            format!("{source}, device {}", device.device_id),
        ));
    }
    let total_active = evaluation
        .active_chromeos
        .saturating_add(evaluation.active_mobile);
    if chromeos_read && mobile_read && total_active == 0 {
        facts.push(obs(
            run,
            "evidence-gap-devices".to_owned(),
            "Evidence gap",
            "No active managed ChromeOS or mobile devices were found in Google Workspace."
                .to_owned(),
            format!("{CHROMEOS_SOURCE}; {MOBILE_SOURCE}"),
        ));
    }
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if evaluation.outcome == workspace::Outcome::InsufficientEvidence
        && chromeos_read
        && mobile_read
        && total_active > 0
        && (evaluation.missing_sync_age_setting
            || !evaluation.missing_releases_platforms.is_empty())
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        let mut missing = Vec::new();
        if !evaluation.missing_releases_platforms.is_empty() {
            let platforms: Vec<&str> = evaluation
                .missing_releases_platforms
                .iter()
                .map(|p| p.as_str())
                .collect();
            missing.push(format!(
                "{} (for {})",
                SUPPORTED_OS_RELEASES.label,
                platforms.join(", ")
            ));
            blocking_settings.push(SUPPORTED_OS_RELEASES.key);
        }
        if evaluation.missing_sync_age_setting {
            missing.push(MAX_SYNC_AGE_DAYS.label.to_owned());
            blocking_settings.push(MAX_SYNC_AGE_DAYS.key);
        }
        facts.push(setting_missing(
            run,
            format!(
                "{} must be configured on this test's page before managed OS release compliance can pass.",
                missing.join(" and ")
            ),
        ));
    }

    let result = CheckResult::new(
        make_collection(
            run,
            CHROMEOS_MOBILE_OS_EOL,
            DEVICE_EOL_COLLECTOR_VERSION,
            coverage,
        ),
        evaluated(evaluation.outcome),
        facts,
        format!(
            "OS lifecycle and N/N-1 release compliance for {total_active} active managed devices in Google Workspace {customer}."
        ),
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());
    within_export(run, result)
}

fn chrome_reports_result(
    run: &Run<'_>,
    reading: &EssentialEightReading,
    settings: &Settings,
) -> CheckResult {
    let customer = run.customer;
    let snapshot = match &reading.chrome_reports {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let inputs = ChromeReportsInputs::unread();
            return CheckResult::new(
                make_collection(
                    run,
                    CHROME_BROWSER_VERSION_EXTENSIONS,
                    CHROME_REPORTS_COLLECTOR_VERSION,
                    Coverage::interrupted(false, coverage_reason(*error)),
                ),
                Outcome::InsufficientEvidence,
                vec![evidence_gap(
                    run,
                    "evidence-gap",
                    CHROME_BROWSER_VERSION_EXTENSIONS.permissions,
                    *error,
                )],
                format!(
                    "Managed Chrome browser versions and extensions of Google Workspace {customer} could not be judged."
                ),
            )
            .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
            .with_settings(settings.clone());
        }
    };

    let supported_majors = listed(settings, SUPPORTED_CHROME_MAJOR_VERSIONS.key).map(|names| {
        names
            .iter()
            .filter_map(|s| s.parse::<u32>().ok())
            .collect::<BTreeSet<_>>()
    });
    let params = chrome_reports::Parameters {
        supported_chrome_major_versions: supported_majors,
        unsupported_extension_ids: listed(settings, UNSUPPORTED_EXTENSION_IDS.key)
            .map(|ids| ids.into_iter().collect()),
    };
    let evaluation = chrome_reports::evaluate(snapshot, &params);

    let mut observed_majors = BTreeSet::new();
    for entry in snapshot.browser_versions.iter().filter(|e| e.count > 0) {
        if let Some(major) = chrome_reports::parse_chrome_major_version(&entry.version) {
            observed_majors.insert(major);
        }
    }
    let configured_flagged: BTreeSet<String> = listed(settings, UNSUPPORTED_EXTENSION_IDS.key)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let matched_unsupported_extensions: Vec<String> = evaluation
        .flagged_apps
        .iter()
        .filter(|app| configured_flagged.contains(&app.app_id))
        .map(|app| app.app_id.clone())
        .collect();
    let flash_player_apps = evaluation
        .flagged_apps
        .iter()
        .filter(|app| app.flash_player)
        .count();
    let inputs = ChromeReportsInputs {
        read: true,
        total_active_browsers: evaluation.total_active_browsers,
        observed_majors: observed_majors.into_iter().collect(),
        unparseable_versions: evaluation.unparseable_versions.len(),
        active_app_count: evaluation.active_app_count,
        active_extension_count: evaluation.active_extension_count,
        matched_unsupported_extensions,
        flash_player_apps,
        count_overflow: evaluation.count_overflow,
    };

    let mut facts = vec![obs(
        run,
        "summary".to_owned(),
        "Managed Chrome browsers and extensions",
        format!(
            "{} active managed Chrome browser installs across {} version groups and {} active extensions inspected; {} unsupported browser entries, {} flagged apps/extensions.",
            evaluation.total_active_browsers,
            snapshot.browser_versions.len(),
            evaluation.active_extension_count,
            evaluation.unsupported_browsers.len(),
            evaluation.flagged_apps.len(),
        ),
        CHROME_REPORTS_SOURCE.to_owned(),
    )];
    if evaluation.total_active_browsers == 0 {
        facts.push(obs(
            run,
            "evidence-gap-browsers".to_owned(),
            "Evidence gap",
            "No active managed Chrome browsers were reported. Confirm Chrome Browser Cloud Management or ChromeOS enrollment is active.".to_owned(),
            CHROME_REPORTS_SOURCE.to_owned(),
        ));
    }
    for (idx, browser) in evaluation.unsupported_browsers.iter().enumerate() {
        let floor = evaluation.min_supported_major.unwrap_or(0);
        facts.push(obs(
            run,
            format!("browser-unsupported-{idx}-{}", browser.major),
            "Unsupported Chrome browser version",
            format!(
                "Chrome {} (major {}, channel {}, system {}) has {} active installs below supported major version {floor} (ISM-1704).",
                browser.version,
                browser.major,
                browser.channel.as_deref().unwrap_or("unspecified"),
                browser.system.as_deref().unwrap_or("unspecified"),
                browser.count,
            ),
            CHROME_REPORTS_SOURCE.to_owned(),
        ));
    }
    for (idx, raw) in evaluation.unparseable_versions.iter().enumerate() {
        facts.push(obs(
            run,
            format!("version-unparseable-{idx}"),
            "Unparseable Chrome version",
            format!("Reported Chrome browser version '{raw}' could not be parsed."),
            CHROME_REPORTS_SOURCE.to_owned(),
        ));
    }
    for app in &evaluation.flagged_apps {
        let reason_text = if app.flash_player {
            "Adobe Flash Player reached vendor end-of-life globally and must be removed (ISM-1704)"
        } else {
            "flagged as a vendor-unsupported extension (ISM-1704)"
        };
        let disabled_note = if app.disabled_installs == 0 {
            String::new()
        } else if app.disabled_installs == app.installs {
            " (disabled by policy, still installed on disk)".to_owned()
        } else {
            format!(
                " ({} disabled by policy, still installed on disk)",
                app.disabled_installs
            )
        };
        facts.push(obs(
            run,
            format!("app-flagged-{}", app.app_id),
            "Unsupported Chrome app or extension",
            format!(
                "{} ({}) has {} active installs{disabled_note}: {reason_text}.",
                app.display_name.as_deref().unwrap_or(&app.app_id),
                app.app_id,
                app.installs,
            ),
            CHROME_REPORTS_SOURCE.to_owned(),
        ));
    }
    let mut coverage = Coverage::complete();
    let mut blocking_settings: Vec<&'static str> = Vec::new();
    if evaluation.outcome == workspace::Outcome::InsufficientEvidence
        && evaluation.total_active_browsers > 0
        && !evaluation.count_overflow
        && (evaluation.missing_version_floor_setting
            || evaluation.missing_unsupported_extensions_setting)
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        let mut missing = Vec::new();
        if evaluation.missing_version_floor_setting {
            missing.push(SUPPORTED_CHROME_MAJOR_VERSIONS.label);
            blocking_settings.push(SUPPORTED_CHROME_MAJOR_VERSIONS.key);
        }
        if evaluation.missing_unsupported_extensions_setting {
            missing.push(UNSUPPORTED_EXTENSION_IDS.label);
            blocking_settings.push(UNSUPPORTED_EXTENSION_IDS.key);
        }
        facts.push(setting_missing(
            run,
            format!(
                "{} must be configured on this test's page before Chrome browser and extension support compliance can pass.",
                missing.join(" and ")
            ),
        ));
    }

    let result = CheckResult::new(
        make_collection(
            run,
            CHROME_BROWSER_VERSION_EXTENSIONS,
            CHROME_REPORTS_COLLECTOR_VERSION,
            coverage,
        ),
        evaluated(evaluation.outcome),
        facts,
        format!(
            "Managed Chrome browser versions and extensions ({} active installs) in Google Workspace {customer}.",
            evaluation.total_active_browsers
        ),
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());
    within_export(run, result)
}

/// Evaluates all three Essential Eight Google Workspace rules for one collection run.
pub fn results(
    run: &Run<'_>,
    reading: &EssentialEightReading,
    settings: &EssentialEightTestSettings,
) -> [CheckResult; 3] {
    [
        chrome_policies_result(run, reading, &settings.chrome_policies),
        device_os_eol_result(run, reading, &settings.device_os_eol),
        chrome_reports_result(run, reading, &settings.chrome_reports),
    ]
}

#[cfg(test)]
mod tests;
