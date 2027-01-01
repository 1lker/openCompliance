//! The Essential Eight Google Workspace rules on the connector contract:
//! 1. Managed Chrome browser policies (`ISM-1412`, `ISM-1485`, `ISM-1486`, `ISM-1585`, E8-UH)
//! 2. ChromeOS and managed mobile OS vendor support (`ISM-1501`, E8-PO)
//! 3. Managed Chrome browser versions and installed extensions (`ISM-1704`, E8-PA)
//! 4. ChromeOS and managed mobile OS latest / previous release currency (`ISM-1407`, E8-PO)
//!
//! Each rule is a pure function of one [`EssentialEightReading`] and its operator [`Settings`].
//! Operating-system and browser support dates and N / N-1 release currencies come from the shipped
//! versioned lifecycle catalog with optional per-workspace overrides; org-specific thresholds that
//! the ISM control text does not state (`max_sync_age_days`, `unsupported_extension_ids`,
//! `ad_blocker_extension_ids`, `required_policy_schemas`) stay unset (`default: None`). Every
//! record carries its judged inputs and settings and replays offline through [`JUDGES`] (and
//! historical `@1` records through [`HISTORICAL_JUDGES`]).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use open_compliance_google_workspace::{
    self as workspace, CHROME_POLICY_SCOPE, CHROME_REPORTS_SCOPE, CHROMEOS_DEVICES_SCOPE,
    EssentialEightReading, MOBILE_DEVICES_SCOPE, ORGUNIT_SCOPE, SourceError,
    chrome_policy::{self, Violation},
    chrome_reports,
    devices::{self, OsPlatform, OsVersion, SupportedRelease},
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
    lifecycle_catalog::{
        self, CurrencyDecision, CurrencyProvenance, CurrencyStatus, DecisionProvenance,
        LifecycleCatalog, LifecycleDecision, ReleaseCurrency, SupportStatus,
    },
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RELEASE_CURRENCY_OVERRIDES_KEY,
        RuleParameterInput, RuleParameters, SUPPORT_DATE_OVERRIDES_KEY, Settings, State,
    },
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
        ..RuleVersion::BASE
    }],
};

pub const CHROMEOS_MOBILE_OS_EOL: RuleIdentity = RuleIdentity {
    id: "google-workspace.chromeos-mobile-os-eol",
    version: "google-workspace.chromeos-mobile-os-eol@2",
    provider: Provider::GoogleWorkspace,
    permissions: &[CHROMEOS_DEVICES_SCOPE, MOBILE_DEVICES_SCOPE],
    check_prefix: "google-device-os-eol",
    record_addressed: true,
    title: "Managed ChromeOS and mobile devices run vendor-supported OS releases",
    statement: "Every active Google Workspace-managed ChromeOS device must be within its vendor auto-update expiration date, and every active managed ChromeOS and mobile device with fresh sync telemetry must run a vendor-supported operating system according to the shipped lifecycle catalog and any per-workspace support-date overrides.",
};

pub const CHROMEOS_MOBILE_OS_EOL_V1: RuleIdentity = RuleIdentity {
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
    how_to_fix: "Replace or deprovision ChromeOS devices past their Google autoUpdateThrough / autoUpdateExpiration date and upgrade any active ChromeOS, Android, iOS, or iPadOS device running an unsupported operating system. Configure the maximum device sync age and any OS support-date overrides (such as fixed end-of-support dates for Android, iOS, or iPadOS) in this test's Settings section. When evidence is insufficient, reconnect Google Workspace with the read-only ChromeOS and mobile device scopes and verify devices are syncing.",
    versions: &[
        RuleVersion {
            version: CHROMEOS_MOBILE_OS_EOL.version,
            checks: "Reads every managed ChromeOS device and managed mobile device through the Admin SDK Directory API. Checks that active ChromeOS devices have not passed Google's vendor autoUpdateThrough date (falling back to autoUpdateExpiration and supportEndDate), evaluates each active ChromeOS and mobile device's OS version against the shipped vendor lifecycle catalog and optional per-workspace OS support-date overrides (support_date_overrides) for ISM-1501, and checks that each device's lastSync timestamp is valid and within the configured freshness limit.",
            passes_when: "Both device inventories were read in full, at least one active device was judged, maximum device sync age is set, every active ChromeOS device has a current or future autoUpdateThrough / autoUpdateExpiration date, and every active ChromeOS and mobile device has fresh lastSync telemetry and an end-of-support date on or after the run's UTC date.",
            fails_when: "Any active ChromeOS device is past its vendor autoUpdateThrough / autoUpdateExpiration date (even when settings are unset or the mobile inventory could not be read), or any active ChromeOS or mobile device runs an operating system whose end-of-support date (from the shipped lifecycle catalog or a workspace override) is earlier than the run's UTC date.",
            insufficient_when: "Either device scope was not granted, Google refused or could not answer, no active managed devices exist, Google left out whether a device is active, an active device has blank or unparseable autoUpdateThrough / autoUpdateExpiration, OS version, or blank/future/unparseable lastSync, a device's lastSync exceeds the configured sync age, maximum sync age is unset, or an active device runs an OS without a published fixed vendor end-of-support date (such as Android, iOS, or iPadOS without an override) or an unmapped OS.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: CHROMEOS_MOBILE_OS_EOL_V1.version,
            checks: "Reads every managed ChromeOS device and managed mobile device through the Admin SDK Directory API. Checks that active ChromeOS devices have not passed Google's vendor autoUpdateThrough date (falling back to autoUpdateExpiration and supportEndDate), that active ChromeOS and approved mobile devices run an operator-configured supported N or N-1 release for their OS platform, and that each device's lastSync timestamp is valid and within the configured freshness limit.",
            passes_when: "Both device inventories were read in full, at least one active device was judged, every active ChromeOS device has a current or future autoUpdateThrough / autoUpdateExpiration date, and every active ChromeOS and mobile device has fresh lastSync telemetry and runs a configured supported OS release.",
            fails_when: "Any active ChromeOS device is past its vendor autoUpdateThrough / autoUpdateExpiration date (even when settings are unset or the mobile inventory could not be read), or any active ChromeOS or mobile device runs an OS version outside the configured supported N/N-1 releases for its platform.",
            insufficient_when: "Either device scope was not granted, Google refused or could not answer, no active managed devices exist, an active device has blank or unparseable autoUpdateThrough / autoUpdateExpiration, OS version, or blank/future/unparseable lastSync, a device's lastSync exceeds the configured sync age, or supported OS releases or maximum sync age are unset while no failure was found.",
            ..RuleVersion::BASE
        },
    ],
};

pub const CHROMEOS_MOBILE_OS_RELEASE_CURRENCY: RuleIdentity = RuleIdentity {
    id: "google-workspace.chromeos-mobile-os-release-currency",
    version: "google-workspace.chromeos-mobile-os-release-currency@1",
    provider: Provider::GoogleWorkspace,
    permissions: &[CHROMEOS_DEVICES_SCOPE, MOBILE_DEVICES_SCOPE],
    check_prefix: "google-device-os-currency",
    record_addressed: true,
    title: "Managed ChromeOS and mobile devices run latest or previous OS release",
    statement: "Every active managed ChromeOS and mobile device with fresh sync telemetry must run the latest or previous (N or N-1) operating system release according to the shipped lifecycle catalog and any per-workspace release-currency overrides.",
};

pub const CHROMEOS_MOBILE_OS_RELEASE_CURRENCY_CATALOG: CatalogRule = CatalogRule {
    rule: CHROMEOS_MOBILE_OS_RELEASE_CURRENCY,
    resource_scope: "Active managed ChromeOS devices and approved mobile devices in the connected Google Workspace tenant.",
    how_to_fix: "Upgrade any active ChromeOS, Android, iOS, or iPadOS device running an operating system release older than the vendor's latest or previous (N or N-1) release. Configure the maximum device sync age and any OS release-currency overrides in this test's Settings section. When evidence is insufficient, reconnect Google Workspace with the read-only ChromeOS and mobile device scopes and verify devices are syncing.",
    versions: &[RuleVersion {
        version: CHROMEOS_MOBILE_OS_RELEASE_CURRENCY.version,
        checks: "Reads every managed ChromeOS device and managed mobile device through the Admin SDK Directory API. Evaluates each active ChromeOS and mobile device's OS version for latest or previous (N or N-1) release currency against the shipped lifecycle catalog and optional per-workspace release-currency overrides (ISM-1407), and checks that each device's lastSync timestamp is valid and within the configured freshness limit. Judged apart from vendor end-of-support dates and hardware autoUpdateExpiration (ISM-1501).",
        passes_when: "Both device inventories were read in full, at least one active device was judged, maximum device sync age is set, and every active ChromeOS and mobile device has fresh lastSync telemetry and runs an operating system classified as latest or previous (N or N-1).",
        fails_when: "Any active ChromeOS or mobile device runs an operating system classified as older than the vendor's latest or previous (N or N-1) release.",
        insufficient_when: "Either device scope was not granted, Google refused or could not answer, no active managed devices exist, Google left out whether a device is active, an active device has blank or unparseable OS version or blank/future/unparseable lastSync, a device's lastSync exceeds the configured sync age, maximum sync age is unset, or an active device runs an OS unmapped in the lifecycle catalog without an override.",
        ..RuleVersion::BASE
    }],
};

pub const CHROME_BROWSER_VERSION_EXTENSIONS: RuleIdentity = RuleIdentity {
    id: "google-workspace.chrome-browser-version-extensions",
    version: "google-workspace.chrome-browser-version-extensions@2",
    provider: Provider::GoogleWorkspace,
    permissions: &[CHROME_REPORTS_SCOPE],
    check_prefix: "google-chrome-versions",
    record_addressed: true,
    title: "Managed Chrome browsers and extensions are vendor-supported",
    statement: "Every active managed Chrome browser must run a vendor-supported major version according to the shipped lifecycle catalog and any per-workspace support-date overrides, and no managed Chrome browser or ChromeOS profile may run Adobe Flash Player or a flagged unsupported Chrome extension.",
};

pub const CHROME_BROWSER_VERSION_EXTENSIONS_V1: RuleIdentity = RuleIdentity {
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
    how_to_fix: "Upgrade managed Chrome browsers running versions past their vendor end-of-support date, and block or remove Adobe Flash Player and any flagged unsupported Chrome extensions in Google Admin console. Configure Chrome support-date overrides if needed and flagged unsupported extension IDs (or confirm none) in this test's Settings section. When evidence is insufficient, reconnect Google Workspace with the read-only Chrome Management reports scope and enroll browsers in Chrome Browser Cloud Management.",
    versions: &[
        RuleVersion {
            version: CHROME_BROWSER_VERSION_EXTENSIONS.version,
            checks: "Reads Chrome browser version counts (reports:countChromeVersions) and installed Chrome app/extension counts across browserDeviceCount, osUserCount, and profileCount (reports:countInstalledApps) through the Chrome Management API. Evaluates each active Chrome browser major version against the shipped vendor lifecycle catalog and optional per-workspace Chrome support-date overrides (support_date_overrides), flags any installed Adobe Flash Player unconditionally (by known Chromium component IDs and exact vendor names), and flags any active install of an operator-flagged unsupported Chrome extension ID (including disabled apps still installed on disk).",
            passes_when: "Both Chrome Management reports were read in full, at least one active managed Chrome browser was reported, every active browser major version has an end-of-support date on or after the run's UTC date, no Adobe Flash Player is installed, and no flagged unsupported Chrome extension is installed (with the unsupported extension list set or confirmed none when extensions are present).",
            fails_when: "Any active managed Chrome browser runs a major version whose end-of-support date (from the shipped lifecycle catalog or a workspace override) is earlier than the run's UTC date, any active install of Adobe Flash Player is present, or any active install matches an operator-flagged unsupported Chrome extension ID.",
            insufficient_when: "The Chrome Management reports read-only scope was not granted, Google refused or could not answer, no active managed Chrome browsers were reported, a browser version cannot be parsed or is unmapped in the lifecycle catalog without an override, or installed extensions exist while the unsupported extension list is unset.",
            ..RuleVersion::BASE
        },
        RuleVersion {
            version: CHROME_BROWSER_VERSION_EXTENSIONS_V1.version,
            checks: "Reads Chrome browser version counts (reports:countChromeVersions) and installed Chrome app/extension counts across browserDeviceCount, osUserCount, and profileCount (reports:countInstalledApps) through the Chrome Management API. Checks active browser major versions against the operator-configured supported Chrome major version floor, flags any installed Adobe Flash Player unconditionally (by known Chromium component IDs and exact vendor names), and flags any active install of an operator-flagged unsupported Chrome extension ID (including disabled apps still installed on disk).",
            passes_when: "Both Chrome Management reports were read in full, at least one active managed Chrome browser was reported, every active browser meets or exceeds the configured supported Chrome major version floor, no Adobe Flash Player is installed, and no flagged unsupported Chrome extension is installed (with the unsupported extension list set or confirmed none when extensions are present).",
            fails_when: "Any active managed Chrome browser runs a major version below the configured supported floor, any active install of Adobe Flash Player is present, or any active install matches an operator-flagged unsupported Chrome extension ID.",
            insufficient_when: "The Chrome Management reports read-only scope was not granted, Google refused or could not answer, no active managed Chrome browsers were reported, a browser version cannot be parsed, the supported Chrome major versions setting is unset or empty, or installed extensions exist while the unsupported extension list is unset.",
            ..RuleVersion::BASE
        },
    ],
};

/// All Essential Eight Google Workspace rules.
pub const RULES: [RuleIdentity; 4] = [
    CHROME_BROWSER_POLICIES,
    CHROMEOS_MOBILE_OS_EOL,
    CHROME_BROWSER_VERSION_EXTENSIONS,
    CHROMEOS_MOBILE_OS_RELEASE_CURRENCY,
];

/// Historical `@1` versions kept replayable alongside current `@2` rules via [`HISTORICAL_JUDGES`].
pub const HISTORICAL_RULES: [RuleIdentity; 2] = [
    CHROMEOS_MOBILE_OS_EOL_V1,
    CHROME_BROWSER_VERSION_EXTENSIONS_V1,
];

/// Catalog entries for all Essential Eight Google Workspace rules.
pub const CATALOG: [CatalogRule; 4] = [
    CHROME_BROWSER_POLICIES_CATALOG,
    CHROMEOS_MOBILE_OS_EOL_CATALOG,
    CHROME_BROWSER_VERSION_EXTENSIONS_CATALOG,
    CHROMEOS_MOBILE_OS_RELEASE_CURRENCY_CATALOG,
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

/// Validates one Google Workspace managed-device `support_date_overrides` entry
/// (`<platform>:<version>=<YYYY-MM-DD>` where `<platform>` is `chromeos`, `android`, `ios`, or `ipados`).
pub fn valid_gws_os_override_entry(raw: &str) -> bool {
    test_settings::parse_override_entry(raw)
        .is_some_and(|(key, _)| devices::valid_supported_release(&key))
}

/// Validates one Google Workspace managed-device `release_currency_overrides` entry
/// (`<platform>:<version>=<latest|previous|older>`).
pub fn valid_gws_os_currency_override_entry(raw: &str) -> bool {
    test_settings::parse_currency_override_entry(raw)
        .is_some_and(|(key, _)| devices::valid_supported_release(&key))
}

/// Validates one Google Workspace Chrome browser `support_date_overrides` entry
/// (`chrome:<major>=<YYYY-MM-DD>` or `<major>=<YYYY-MM-DD>`).
pub fn valid_gws_chrome_override_entry(raw: &str) -> bool {
    test_settings::parse_override_entry(raw).is_some_and(|(key, _)| {
        !key.chars().any(char::is_whitespace)
            && chrome_reports::valid_chrome_major_version(
                key.strip_prefix("chrome:").unwrap_or(&key),
            )
    })
}

/// Historical `@1` parameter kept so stored `@1` device OS records continue to replay offline.
const SUPPORTED_OS_RELEASES_V1: Parameter = Parameter {
    key: "supported_os_releases",
    label: "Supported OS releases (N / N-1)",
    description: "Vendor-supported latest and previous OS releases as platform:version entries such as chromeos:132, android:15, ios:18, or ipados:18 (ISM-1407, ISM-1501).",
    kind: Kind::Names,
    default: None,
    valid_name: devices::valid_supported_release,
    name_hint: "platform:version (for example chromeos:132, android:15, ios:18)",
    ignore_case: true,
};

pub const OS_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "OS support-date overrides",
    description: "Optional per-workspace end-of-support date overrides in canonical <platform>:<version>=<YYYY-MM-DD> form taking precedence over the shipped lifecycle catalog. Unset or confirmed none uses the shipped lifecycle catalog (ISM-1501).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gws_os_override_entry,
    name_hint: "<platform>:<version>=<YYYY-MM-DD> (for example android:16=2028-06-01)",
    ignore_case: true,
};

pub const OS_RELEASE_CURRENCY_OVERRIDES: Parameter = Parameter {
    key: RELEASE_CURRENCY_OVERRIDES_KEY,
    label: "OS release-currency overrides",
    description: "Optional per-workspace latest or previous (N / N-1) release currency overrides in canonical <platform>:<version>=<latest|previous|older> form (for example chromeos:150=previous). Unset or confirmed none uses the shipped lifecycle catalog (ISM-1407).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gws_os_currency_override_entry,
    name_hint: "<platform>:<version>=<latest|previous|older> (for example chromeos:150=older)",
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

/// Historical `@1` parameter kept so stored `@1` Chrome report records continue to replay offline.
const SUPPORTED_CHROME_MAJOR_VERSIONS_V1: Parameter = Parameter {
    key: "supported_chrome_major_versions",
    label: "Supported Chrome major versions",
    description: "Google-supported Chrome major version numbers (for example 131, 132); the lowest listed major version is the supported floor (ISM-1704).",
    kind: Kind::Names,
    default: None,
    valid_name: chrome_reports::valid_chrome_major_version,
    name_hint: "Chrome major version number (for example 132)",
    ignore_case: false,
};

pub const CHROME_SUPPORT_DATE_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "Chrome support-date overrides",
    description: "Optional per-workspace Chrome browser end-of-support date overrides formatted as chrome:<major>=<YYYY-MM-DD> or <major>=<YYYY-MM-DD> taking precedence over the shipped lifecycle catalog. Unset or confirmed none uses the shipped lifecycle catalog (ISM-1704).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gws_chrome_override_entry,
    name_hint: "chrome:<major>=<YYYY-MM-DD> (for example chrome:156=2027-01-05)",
    ignore_case: true,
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

pub const PARAMETERS: [RuleParameters; 4] = [
    RuleParameters {
        rule_id: CHROME_BROWSER_POLICIES.id,
        parameters: &[AD_BLOCKER_EXTENSION_IDS, REQUIRED_POLICY_SCHEMAS],
    },
    RuleParameters {
        rule_id: CHROMEOS_MOBILE_OS_EOL.id,
        parameters: &[OS_SUPPORT_DATE_OVERRIDES, MAX_SYNC_AGE_DAYS],
    },
    RuleParameters {
        rule_id: CHROME_BROWSER_VERSION_EXTENSIONS.id,
        parameters: &[CHROME_SUPPORT_DATE_OVERRIDES, UNSUPPORTED_EXTENSION_IDS],
    },
    RuleParameters {
        rule_id: CHROMEOS_MOBILE_OS_RELEASE_CURRENCY.id,
        parameters: &[OS_RELEASE_CURRENCY_OVERRIDES, MAX_SYNC_AGE_DAYS],
    },
];

/// Input control metadata for Google Workspace settings whose controls extend
/// [`ParameterInput::default_for`].
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: CHROMEOS_MOBILE_OS_EOL.id,
        key: OS_SUPPORT_DATE_OVERRIDES.key,
        input: ParameterInput {
            control: Control::SupportDateOverrides,
            bounds: None,
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: CHROME_BROWSER_VERSION_EXTENSIONS.id,
        key: CHROME_SUPPORT_DATE_OVERRIDES.key,
        input: ParameterInput {
            control: Control::SupportDateOverrides,
            bounds: None,
            options: &[],
        },
    },
];

pub const JUDGES: [Judge; 4] = [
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
    Judge {
        rule_id: CHROMEOS_MOBILE_OS_RELEASE_CURRENCY.id,
        rule_version: CHROMEOS_MOBILE_OS_RELEASE_CURRENCY.version,
        judge: judge_device_os_currency,
    },
];

/// Offline replay judges for historical `@1` Google Workspace lifecycle rules kept replayable after `@2`.
pub const HISTORICAL_JUDGES: [Judge; 2] = [
    Judge {
        rule_id: CHROMEOS_MOBILE_OS_EOL_V1.id,
        rule_version: CHROMEOS_MOBILE_OS_EOL_V1.version,
        judge: judge_device_os_eol_v1,
    },
    Judge {
        rule_id: CHROME_BROWSER_VERSION_EXTENSIONS_V1.id,
        rule_version: CHROME_BROWSER_VERSION_EXTENSIONS_V1.version,
        judge: judge_chrome_reports_v1,
    },
];

/// Settings for the four Essential Eight Google Workspace tests in one run.
pub struct EssentialEightTestSettings {
    pub chrome_policies: Settings,
    pub device_os_eol: Settings,
    pub chrome_reports: Settings,
    pub device_os_currency: Settings,
}

impl EssentialEightTestSettings {
    pub fn defaults() -> Self {
        Self {
            chrome_policies: Settings::defaults(PARAMETERS[0].parameters),
            device_os_eol: Settings::defaults(PARAMETERS[1].parameters),
            chrome_reports: Settings::defaults(PARAMETERS[2].parameters),
            device_os_currency: Settings::defaults(PARAMETERS[3].parameters),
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

fn format_os_version(major: u32, minor: Option<u32>) -> String {
    match minor {
        Some(minor) => format!("{major}.{minor}"),
        None => major.to_string(),
    }
}

fn catalog_metadata_from_decision(
    decision: &LifecycleDecision,
) -> (Option<String>, Option<NaiveDate>, bool) {
    match &decision.provenance {
        DecisionProvenance::LifecycleCatalog {
            entry_id,
            end_of_support_date,
            ..
        } => (
            Some(entry_id.clone()),
            *end_of_support_date,
            end_of_support_date.is_none(),
        ),
        DecisionProvenance::Unmapped { .. } | DecisionProvenance::WorkspaceOverride { .. } => {
            (None, None, false)
        }
    }
}

fn catalog_currency_metadata_from_decision(
    decision: &CurrencyDecision,
) -> (Option<String>, Option<ReleaseCurrency>, bool) {
    match &decision.provenance {
        CurrencyProvenance::LifecycleCatalog {
            entry_id,
            release_currency,
            ..
        } => (
            Some(entry_id.clone()),
            *release_currency,
            release_currency.is_none(),
        ),
        CurrencyProvenance::Unmapped { .. } | CurrencyProvenance::WorkspaceOverride { .. } => {
            (None, None, false)
        }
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

/// Historical `@1` judged inputs for `google-workspace.chromeos-mobile-os-eol@1`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceOsV1Inputs {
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

impl DeviceOsV1Inputs {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedOsCatalogVersion {
    platform: OsPlatform,
    major: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minor: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl RecordedOsCatalogVersion {
    fn key(&self) -> (OsPlatform, u32, Option<u32>) {
        (self.platform, self.major, self.minor)
    }

    fn consistent(&self) -> bool {
        if !(1..=9999).contains(&self.major) || self.minor.is_some_and(|m| m > 9999) {
            return false;
        }
        match &self.catalog_entry_id {
            Some(id) => {
                !id.is_empty()
                    && (self.catalog_end_of_support_date.is_some()
                        != self.catalog_no_published_end_date)
            }
            None => {
                self.catalog_end_of_support_date.is_none() && !self.catalog_no_published_end_date
            }
        }
    }

    fn status(
        &self,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> SupportStatus {
        let ver_str = format_os_version(self.major, self.minor);
        if let Some(decision) = LifecycleCatalog::evaluate_platform_override(
            self.platform.as_str(),
            &ver_str,
            run_date,
            overrides,
        ) {
            return decision.status;
        }
        if let Some(date) = self.catalog_end_of_support_date {
            lifecycle_catalog::status_for_date(date, run_date)
        } else if self.catalog_no_published_end_date {
            SupportStatus::NoPublishedEndDate
        } else {
            SupportStatus::Unknown
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceOsV2Inputs {
    catalog_version: String,
    chromeos_read: bool,
    mobile_read: bool,
    active_chromeos: usize,
    active_mobile: usize,
    expired_chromeos: usize,
    missing_telemetry: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_last_sync: Option<DateTime<Utc>>,
    observed_versions: Vec<RecordedOsCatalogVersion>,
}

impl DeviceOsV2Inputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.catalog_version.is_empty() {
            return false;
        }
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
            .all(|pair| pair[0].key() < pair[1].key())
            && self
                .observed_versions
                .iter()
                .all(RecordedOsCatalogVersion::consistent)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedOsCurrencyVersion {
    platform: OsPlatform,
    major: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minor: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_release_currency: Option<ReleaseCurrency>,
    #[serde(default)]
    catalog_no_published_currency_rule: bool,
}

impl RecordedOsCurrencyVersion {
    fn key(&self) -> (OsPlatform, u32, Option<u32>) {
        (self.platform, self.major, self.minor)
    }

    fn consistent(&self) -> bool {
        if !(1..=9999).contains(&self.major) || self.minor.is_some_and(|m| m > 9999) {
            return false;
        }
        match &self.catalog_entry_id {
            Some(id) => {
                !id.is_empty()
                    && (self.catalog_release_currency.is_some()
                        != self.catalog_no_published_currency_rule)
            }
            None => {
                self.catalog_release_currency.is_none() && !self.catalog_no_published_currency_rule
            }
        }
    }

    fn status(&self, overrides: &BTreeMap<String, ReleaseCurrency>) -> CurrencyStatus {
        let ver_str = format_os_version(self.major, self.minor);
        if let Some(decision) = LifecycleCatalog::evaluate_platform_currency_override(
            self.platform.as_str(),
            &ver_str,
            overrides,
        ) {
            return decision.status;
        }
        if let Some(currency) = self.catalog_release_currency {
            lifecycle_catalog::status_for_currency(currency)
        } else if self.catalog_no_published_currency_rule {
            CurrencyStatus::NoPublishedCurrencyRule
        } else {
            CurrencyStatus::Unknown
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceOsCurrencyInputs {
    catalog_version: String,
    chromeos_read: bool,
    mobile_read: bool,
    active_chromeos: usize,
    active_mobile: usize,
    missing_telemetry: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oldest_last_sync: Option<DateTime<Utc>>,
    observed_versions: Vec<RecordedOsCurrencyVersion>,
}

impl DeviceOsCurrencyInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        if self.catalog_version.is_empty() {
            return false;
        }
        let Some(total_active) = self.active_chromeos.checked_add(self.active_mobile) else {
            return false;
        };
        if !self.chromeos_read && self.active_chromeos > 0 {
            return false;
        }
        if !self.mobile_read && self.active_mobile > 0 {
            return false;
        }
        if self.missing_telemetry > total_active || self.observed_versions.len() > total_active {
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
            .all(|pair| pair[0].key() < pair[1].key())
            && self
                .observed_versions
                .iter()
                .all(RecordedOsCurrencyVersion::consistent)
    }
}

/// Historical `@1` judged inputs for `google-workspace.chrome-browser-version-extensions@1`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChromeReportsV1Inputs {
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

impl ChromeReportsV1Inputs {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedChromeMajor {
    major: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalog_end_of_support_date: Option<NaiveDate>,
    #[serde(default)]
    catalog_no_published_end_date: bool,
}

impl RecordedChromeMajor {
    fn consistent(&self) -> bool {
        if !(1..=9999).contains(&self.major) {
            return false;
        }
        match &self.catalog_entry_id {
            Some(id) => {
                !id.is_empty()
                    && (self.catalog_end_of_support_date.is_some()
                        != self.catalog_no_published_end_date)
            }
            None => {
                self.catalog_end_of_support_date.is_none() && !self.catalog_no_published_end_date
            }
        }
    }

    fn status(
        &self,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> SupportStatus {
        if let Some(decision) =
            LifecycleCatalog::evaluate_gws_chrome_override(self.major, run_date, overrides)
        {
            return decision.status;
        }
        if let Some(date) = self.catalog_end_of_support_date {
            lifecycle_catalog::status_for_date(date, run_date)
        } else if self.catalog_no_published_end_date {
            SupportStatus::NoPublishedEndDate
        } else {
            SupportStatus::Unknown
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChromeReportsV2Inputs {
    catalog_version: String,
    read: bool,
    total_active_browsers: u64,
    observed_majors: Vec<RecordedChromeMajor>,
    unparseable_versions: usize,
    active_app_count: usize,
    active_extension_count: usize,
    /// Strictly sorted unique active Chrome extension IDs matching `unsupported_extension_ids`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    matched_unsupported_extensions: Vec<String>,
    flash_player_apps: usize,
    count_overflow: bool,
}

impl ChromeReportsV2Inputs {
    fn unread(catalog_version: String) -> Self {
        Self {
            catalog_version,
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
        if self.catalog_version.is_empty() {
            return false;
        }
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
            .all(|pair| pair[0].major < pair[1].major)
            || !self
                .observed_majors
                .iter()
                .all(RecordedChromeMajor::consistent)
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

fn device_os_v1_outcome(
    inputs: &DeviceOsV1Inputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let releases: Option<Vec<SupportedRelease>> = listed(settings, SUPPORTED_OS_RELEASES_V1.key)
        .map(|names| {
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

fn device_os_v2_outcome(
    inputs: &DeviceOsV2Inputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let run_date = finished_at.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let max_sync_age_days = settings.days(MAX_SYNC_AGE_DAYS.key);

    let mut any_unsupported = false;
    let mut any_indeterminate = false;
    for observed in &inputs.observed_versions {
        match observed.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => any_unsupported = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => {
                any_indeterminate = true;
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
        || any_indeterminate
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn device_os_currency_outcome(
    inputs: &DeviceOsCurrencyInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let max_sync_age_days = settings.days(MAX_SYNC_AGE_DAYS.key);

    let mut any_outdated = false;
    let mut any_indeterminate = false;
    for observed in &inputs.observed_versions {
        match observed.status(&overrides) {
            CurrencyStatus::Current => {}
            CurrencyStatus::Outdated => any_outdated = true,
            CurrencyStatus::NoPublishedCurrencyRule | CurrencyStatus::Unknown => {
                any_indeterminate = true;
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

    if any_outdated {
        Outcome::Failed
    } else if !inputs.chromeos_read
        || !inputs.mobile_read
        || total_active == 0
        || inputs.missing_telemetry > 0
        || stale_sync
        || max_sync_age_days.is_none()
        || any_indeterminate
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn chrome_reports_v1_outcome(inputs: &ChromeReportsV1Inputs, settings: &Settings) -> Outcome {
    if !inputs.read || inputs.count_overflow {
        return Outcome::InsufficientEvidence;
    }
    let min_supported = listed(settings, SUPPORTED_CHROME_MAJOR_VERSIONS_V1.key)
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

fn chrome_reports_v2_outcome(
    inputs: &ChromeReportsV2Inputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    if !inputs.read || inputs.count_overflow {
        return Outcome::InsufficientEvidence;
    }
    let run_date = finished_at.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let unsupported_exts = listed(settings, UNSUPPORTED_EXTENSION_IDS.key);

    let mut any_unsupported_browser = false;
    let mut any_indeterminate_browser = false;
    for entry in &inputs.observed_majors {
        match entry.status(run_date, &overrides) {
            SupportStatus::Supported => {}
            SupportStatus::Unsupported => any_unsupported_browser = true,
            SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => {
                any_indeterminate_browser = true;
            }
        }
    }
    let any_flagged_ext = unsupported_exts.as_deref().is_some_and(|flagged| {
        flagged.iter().any(|id| {
            inputs
                .matched_unsupported_extensions
                .binary_search(id)
                .is_ok()
        })
    });

    if any_unsupported_browser || any_flagged_ext || inputs.flash_player_apps > 0 {
        Outcome::Failed
    } else if inputs.total_active_browsers == 0
        || inputs.unparseable_versions > 0
        || any_indeterminate_browser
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

fn judge_device_os_eol_v1(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged
        .settings
        .conforms(&[SUPPORTED_OS_RELEASES_V1, MAX_SYNC_AGE_DAYS])
    {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsV1Inputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(device_os_v1_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

fn judge_device_os_eol(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[1].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsV2Inputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(device_os_v2_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

fn judge_device_os_currency(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[3].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<DeviceOsCurrencyInputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(judged.finished_at))?;
    Some(device_os_currency_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
}

fn judge_chrome_reports_v1(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(&[
        SUPPORTED_CHROME_MAJOR_VERSIONS_V1,
        UNSUPPORTED_EXTENSION_IDS,
    ]) {
        return None;
    }
    let inputs = serde_json::from_value::<ChromeReportsV1Inputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(&judged.settings))?;
    Some(chrome_reports_v1_outcome(&inputs, &judged.settings))
}

fn judge_chrome_reports(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS[2].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<ChromeReportsV2Inputs>(judged.judged.clone())
        .ok()
        .filter(|inputs| inputs.consistent(&judged.settings))?;
    Some(chrome_reports_v2_outcome(
        &inputs,
        &judged.settings,
        judged.finished_at,
    ))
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
/// `CredentialRefused`, strictly separate from missing OAuth scopes (`ScopeDenied`: 403 /
/// `insufficientPermissions` -> `MissingPermission`).
fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ScopeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::Configuration
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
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
        SourceError::Configuration
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => {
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

const TRIM_PREFIXES: [&str; 9] = [
    "ou-violation-",
    "device-fail-",
    "device-gap-",
    "browser-unsupported-",
    "browser-unmapped-",
    "app-flagged-",
    "version-unparseable-",
    "device-os-provenance-",
    "browser-provenance-",
];

fn within_export(run: &Run<'_>, result: CheckResult) -> CheckResult {
    if portable::fits(run.workspace, &result) {
        return result;
    }
    let mut trimmable: Vec<usize> = Vec::new();
    let mut trimmable_provenance: Vec<usize> = Vec::new();
    for (index, fact) in result.observations().iter().enumerate() {
        if fact.key.starts_with("device-os-provenance-")
            || fact.key.starts_with("browser-provenance-")
        {
            trimmable_provenance.push(index);
        } else if TRIM_PREFIXES
            .iter()
            .any(|prefix| fact.key.starts_with(prefix))
        {
            trimmable.push(index);
        }
    }
    trimmable.extend(trimmable_provenance);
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
    let mut resources = super::Failures::new(
        !evaluation.missing_ad_blocker_setting && !evaluation.missing_required_schemas_setting,
    );
    for ou in &evaluation.non_compliant_ous {
        resources.add("orgUnits", &ou.org_unit_id, None);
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
    resources.attach(run.workspace, within_export(run, result))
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

    let catalog = lifecycle_catalog::shipped();
    let run_date = run.finished_at.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();
    let max_sync_age_days = settings.days(MAX_SYNC_AGE_DAYS.key);

    let mut active_chromeos: usize = 0;
    let mut inactive_chromeos: usize = 0;
    let mut active_mobile: usize = 0;
    let mut inactive_mobile: usize = 0;
    let mut expired_chromeos: usize = 0;
    let mut missing_telemetry: usize = 0;
    let mut oldest_last_sync: Option<DateTime<Utc>> = None;
    let mut observed_versions: BTreeMap<(OsPlatform, u32, Option<u32>), RecordedOsCatalogVersion> =
        BTreeMap::new();
    let mut supported_provenance: BTreeMap<(OsPlatform, u32, Option<u32>), (usize, String)> =
        BTreeMap::new();
    let mut resources =
        super::Failures::new(chromeos_read && mobile_read && max_sync_age_days.is_some());
    let mut failing_obs: Vec<Observation> = Vec::new();
    let mut gap_obs: Vec<Observation> = Vec::new();

    if let Ok(list) = &reading.devices.chromeos {
        for device in list {
            if device.status_unstated() {
                active_chromeos = active_chromeos.saturating_add(1);
                missing_telemetry = missing_telemetry.saturating_add(1);
                resources.invalidate();
                gap_obs.push(status_gap(
                    run,
                    "chromeos",
                    &device.device_id,
                    CHROMEOS_SOURCE,
                ));
                continue;
            }
            if !device.active() {
                inactive_chromeos = inactive_chromeos.saturating_add(1);
                continue;
            }
            active_chromeos = active_chromeos.saturating_add(1);
            let mut failures = Vec::new();
            let mut gaps = Vec::new();
            let mut missing_any = false;

            match device.effective_auto_update_expiration() {
                Some(exp) if exp <= run.finished_at => {
                    expired_chromeos = expired_chromeos.saturating_add(1);
                    failures.push(format!(
                        "autoUpdateThrough/autoUpdateExpiration passed on {} (ISM-1501)",
                        exp.format("%-d %b %Y")
                    ));
                }
                Some(_) => {}
                None => {
                    missing_any = true;
                    gaps.push(
                        "blank or unparseable autoUpdateThrough/autoUpdateExpiration".to_owned(),
                    );
                }
            }

            let raw_os = device
                .os_version
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            match devices::parse_chromeos_version(raw_os) {
                Some(ver) => {
                    let ver_str = format_os_version(ver.major, ver.minor);
                    let decision = catalog.evaluate_gws_device(
                        ver.platform.as_str(),
                        &ver_str,
                        run_date,
                        &overrides,
                    );
                    let provenance = decision.provenance_summary();
                    observed_versions
                        .entry((ver.platform, ver.major, ver.minor))
                        .or_insert_with(|| {
                            let baseline = if matches!(
                                decision.provenance,
                                DecisionProvenance::WorkspaceOverride { .. }
                            ) {
                                catalog.evaluate_gws_device(
                                    ver.platform.as_str(),
                                    &ver_str,
                                    run_date,
                                    &no_overrides,
                                )
                            } else {
                                decision.clone()
                            };
                            let (
                                catalog_entry_id,
                                catalog_end_of_support_date,
                                catalog_no_published_end_date,
                            ) = catalog_metadata_from_decision(&baseline);
                            RecordedOsCatalogVersion {
                                platform: ver.platform,
                                major: ver.major,
                                minor: ver.minor,
                                catalog_entry_id,
                                catalog_end_of_support_date,
                                catalog_no_published_end_date,
                            }
                        });
                    match decision.status {
                        SupportStatus::Supported => {
                            let entry = supported_provenance
                                .entry((ver.platform, ver.major, ver.minor))
                                .or_insert_with(|| (0, provenance.clone()));
                            entry.0 = entry.0.saturating_add(1);
                        }
                        SupportStatus::Unsupported => failures.push(format!(
                            "chromeos OS version '{raw_os}' is unsupported as of {run_date}; decided by {provenance} (ISM-1501)"
                        )),
                        SupportStatus::NoPublishedEndDate => gaps.push(format!(
                            "chromeos OS version '{raw_os}' has no published fixed vendor end-of-support date ({provenance}); add an override under {} on this test's Settings page",
                            OS_SUPPORT_DATE_OVERRIDES.key
                        )),
                        SupportStatus::Unknown => gaps.push(format!(
                            "chromeos OS version '{raw_os}' is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page",
                            OS_SUPPORT_DATE_OVERRIDES.key
                        )),
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank or unparseable OS version".to_owned());
                }
            }

            match devices::parse_last_sync(device.last_sync.as_deref(), run.finished_at) {
                Some(ts) => {
                    oldest_last_sync = Some(oldest_last_sync.map_or(ts, |prev| prev.min(ts)));
                    if let Some(max_days) = max_sync_age_days {
                        let age = run.finished_at.signed_duration_since(ts);
                        if age > TimeDelta::days(i64::from(max_days)) {
                            gaps.push(format!(
                                "lastSync {} is {} days old",
                                ts.format("%-d %b %Y"),
                                age.num_days()
                            ));
                        }
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank, future, or unparseable lastSync".to_owned());
                }
            }

            if missing_any {
                missing_telemetry = missing_telemetry.saturating_add(1);
            }
            if !gaps.is_empty() {
                resources.invalidate();
            }
            let id = device.device_id.trim();
            if !failures.is_empty() {
                resources.add("chromeos", &device.device_id, None);
                failing_obs.push(obs(
                    run,
                    format!("device-fail-chromeos-{id}"),
                    "Unsupported or expired device OS",
                    format!("chromeos device {id}: {}.", failures.join("; ")),
                    format!("{CHROMEOS_SOURCE}, device {id}"),
                ));
            } else if !gaps.is_empty() {
                gap_obs.push(obs(
                    run,
                    format!("device-gap-chromeos-{id}"),
                    "Device telemetry or lifecycle gap",
                    format!("chromeos device {id}: {}.", gaps.join("; ")),
                    format!("{CHROMEOS_SOURCE}, device {id}"),
                ));
            }
        }
    }

    if let Ok(list) = &reading.devices.mobile {
        for device in list {
            if device.status_unstated() {
                active_mobile = active_mobile.saturating_add(1);
                missing_telemetry = missing_telemetry.saturating_add(1);
                resources.invalidate();
                gap_obs.push(status_gap(
                    run,
                    "mobile",
                    &device.resource_id,
                    MOBILE_SOURCE,
                ));
                continue;
            }
            if !device.active() {
                inactive_mobile = inactive_mobile.saturating_add(1);
                continue;
            }
            active_mobile = active_mobile.saturating_add(1);
            let mut failures = Vec::new();
            let mut gaps = Vec::new();
            let mut missing_any = false;

            let observed_label = device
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
            match devices::parse_mobile_os_version(
                device.os.as_deref(),
                device.release_version.as_deref(),
                device.device_type.as_deref(),
            ) {
                Some(ver) => {
                    let ver_str = format_os_version(ver.major, ver.minor);
                    let decision = catalog.evaluate_gws_device(
                        ver.platform.as_str(),
                        &ver_str,
                        run_date,
                        &overrides,
                    );
                    let provenance = decision.provenance_summary();
                    observed_versions
                        .entry((ver.platform, ver.major, ver.minor))
                        .or_insert_with(|| {
                            let baseline = if matches!(
                                decision.provenance,
                                DecisionProvenance::WorkspaceOverride { .. }
                            ) {
                                catalog.evaluate_gws_device(
                                    ver.platform.as_str(),
                                    &ver_str,
                                    run_date,
                                    &no_overrides,
                                )
                            } else {
                                decision.clone()
                            };
                            let (
                                catalog_entry_id,
                                catalog_end_of_support_date,
                                catalog_no_published_end_date,
                            ) = catalog_metadata_from_decision(&baseline);
                            RecordedOsCatalogVersion {
                                platform: ver.platform,
                                major: ver.major,
                                minor: ver.minor,
                                catalog_entry_id,
                                catalog_end_of_support_date,
                                catalog_no_published_end_date,
                            }
                        });
                    match decision.status {
                        SupportStatus::Supported => {
                            let entry = supported_provenance
                                .entry((ver.platform, ver.major, ver.minor))
                                .or_insert_with(|| (0, provenance.clone()));
                            entry.0 = entry.0.saturating_add(1);
                        }
                        SupportStatus::Unsupported => failures.push(format!(
                            "{} OS version '{observed_label}' is unsupported as of {run_date}; decided by {provenance} (ISM-1501)",
                            ver.platform
                        )),
                        SupportStatus::NoPublishedEndDate => gaps.push(format!(
                            "{} OS version '{observed_label}' has no published fixed vendor end-of-support date ({provenance}); add an override under {} on this test's Settings page",
                            ver.platform, OS_SUPPORT_DATE_OVERRIDES.key
                        )),
                        SupportStatus::Unknown => gaps.push(format!(
                            "{} OS version '{observed_label}' is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page",
                            ver.platform, OS_SUPPORT_DATE_OVERRIDES.key
                        )),
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank or unparseable OS version".to_owned());
                }
            }

            match devices::parse_last_sync(device.last_sync.as_deref(), run.finished_at) {
                Some(ts) => {
                    oldest_last_sync = Some(oldest_last_sync.map_or(ts, |prev| prev.min(ts)));
                    if let Some(max_days) = max_sync_age_days {
                        let age = run.finished_at.signed_duration_since(ts);
                        if age > TimeDelta::days(i64::from(max_days)) {
                            gaps.push(format!(
                                "lastSync {} is {} days old",
                                ts.format("%-d %b %Y"),
                                age.num_days()
                            ));
                        }
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank, future, or unparseable lastSync".to_owned());
                }
            }

            if missing_any {
                missing_telemetry = missing_telemetry.saturating_add(1);
            }
            // Key mobile device observations by Admin SDK's unique primary `resourceId`.
            if !gaps.is_empty() {
                resources.invalidate();
            }
            let id = device.resource_id.trim();
            if !failures.is_empty() {
                resources.add("mobile", &device.resource_id, None);
                failing_obs.push(obs(
                    run,
                    format!("device-fail-mobile-{id}"),
                    "Unsupported device OS",
                    format!("mobile device {id}: {}.", failures.join("; ")),
                    format!("{MOBILE_SOURCE}, device {id}"),
                ));
            } else if !gaps.is_empty() {
                gap_obs.push(obs(
                    run,
                    format!("device-gap-mobile-{id}"),
                    "Device telemetry or lifecycle gap",
                    format!("mobile device {id}: {}.", gaps.join("; ")),
                    format!("{MOBILE_SOURCE}, device {id}"),
                ));
            }
        }
    }

    let inputs = DeviceOsV2Inputs {
        catalog_version: catalog.catalog_version.clone(),
        chromeos_read,
        mobile_read,
        active_chromeos,
        active_mobile,
        expired_chromeos,
        missing_telemetry,
        oldest_last_sync,
        observed_versions: observed_versions.into_values().collect(),
    };
    let outcome = device_os_v2_outcome(&inputs, settings, run.finished_at);
    let total_active = active_chromeos.saturating_add(active_mobile);

    facts.push(obs(
        run,
        "summary".to_owned(),
        "Managed ChromeOS and mobile devices",
        format!(
            "{active_chromeos} active ChromeOS ({inactive_chromeos} inactive) and {active_mobile} active mobile ({inactive_mobile} inactive) devices inspected; {} failing, {} with telemetry or lifecycle gaps.",
            failing_obs.len(),
            gap_obs.len(),
        ),
        format!("{CHROMEOS_SOURCE}; {MOBILE_SOURCE}"),
    ));
    facts.extend(failing_obs);
    facts.extend(gap_obs);
    for ((platform, major, minor), (count, provenance)) in supported_provenance {
        let ver_str = format_os_version(major, minor);
        let noun = if count == 1 { "device" } else { "devices" };
        let source = if platform == OsPlatform::ChromeOs {
            CHROMEOS_SOURCE
        } else {
            MOBILE_SOURCE
        };
        facts.push(obs(
            run,
            format!("device-os-provenance-{}-{ver_str}", platform.as_str()),
            "Lifecycle support provenance",
            format!(
                "{platform} {ver_str} ({count} {noun}): vendor-supported as of {run_date}; decided by {provenance}."
            ),
            source.to_owned(),
        ));
    }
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
    if outcome == Outcome::InsufficientEvidence
        && chromeos_read
        && mobile_read
        && total_active > 0
        && max_sync_age_days.is_none()
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        blocking_settings.push(MAX_SYNC_AGE_DAYS.key);
        facts.push(setting_missing(
            run,
            format!(
                "{} must be configured on this test's page before managed OS support compliance can pass.",
                MAX_SYNC_AGE_DAYS.label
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
        outcome,
        facts,
        format!(
            "OS vendor support compliance (ISM-1501) for {total_active} active managed devices in Google Workspace {customer}."
        ),
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());
    resources.attach(run.workspace, within_export(run, result))
}

fn device_os_currency_result(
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

    let catalog = lifecycle_catalog::shipped();
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();
    let run_date = run.finished_at.date_naive();
    let max_sync_age_days = settings.days(MAX_SYNC_AGE_DAYS.key);

    let mut active_chromeos: usize = 0;
    let mut inactive_chromeos: usize = 0;
    let mut active_mobile: usize = 0;
    let mut inactive_mobile: usize = 0;
    let mut missing_telemetry: usize = 0;
    let mut oldest_last_sync: Option<DateTime<Utc>> = None;
    let mut observed_versions: BTreeMap<(OsPlatform, u32, Option<u32>), RecordedOsCurrencyVersion> =
        BTreeMap::new();
    let mut supported_provenance: BTreeMap<(OsPlatform, u32, Option<u32>), (usize, String)> =
        BTreeMap::new();
    let mut resources =
        super::Failures::new(chromeos_read && mobile_read && max_sync_age_days.is_some());
    let mut failing_obs: Vec<Observation> = Vec::new();
    let mut gap_obs: Vec<Observation> = Vec::new();

    if let Ok(list) = &reading.devices.chromeos {
        for device in list {
            if device.status_unstated() {
                active_chromeos = active_chromeos.saturating_add(1);
                missing_telemetry = missing_telemetry.saturating_add(1);
                resources.invalidate();
                gap_obs.push(status_gap(
                    run,
                    "chromeos",
                    &device.device_id,
                    CHROMEOS_SOURCE,
                ));
                continue;
            }
            if !device.active() {
                inactive_chromeos = inactive_chromeos.saturating_add(1);
                continue;
            }
            active_chromeos = active_chromeos.saturating_add(1);
            let mut failures = Vec::new();
            let mut gaps = Vec::new();
            let mut missing_any = false;

            let raw_os = device
                .os_version
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            match devices::parse_chromeos_version(raw_os) {
                Some(ver) => {
                    let ver_str = format_os_version(ver.major, ver.minor);
                    let decision = catalog.evaluate_gws_device_currency(
                        ver.platform.as_str(),
                        &ver_str,
                        run_date,
                        &overrides,
                    );
                    let provenance = decision.provenance_summary();
                    observed_versions
                        .entry((ver.platform, ver.major, ver.minor))
                        .or_insert_with(|| {
                            let baseline = if matches!(
                                decision.provenance,
                                CurrencyProvenance::WorkspaceOverride { .. }
                            ) {
                                catalog.evaluate_gws_device_currency(
                                    ver.platform.as_str(),
                                    &ver_str,
                                    run_date,
                                    &no_overrides,
                                )
                            } else {
                                decision.clone()
                            };
                            let (
                                catalog_entry_id,
                                catalog_release_currency,
                                catalog_no_published_currency_rule,
                            ) = catalog_currency_metadata_from_decision(&baseline);
                            RecordedOsCurrencyVersion {
                                platform: ver.platform,
                                major: ver.major,
                                minor: ver.minor,
                                catalog_entry_id,
                                catalog_release_currency,
                                catalog_no_published_currency_rule,
                            }
                        });
                    match decision.status {
                        CurrencyStatus::Current => {
                            let entry = supported_provenance
                                .entry((ver.platform, ver.major, ver.minor))
                                .or_insert_with(|| (0, provenance.clone()));
                            entry.0 = entry.0.saturating_add(1);
                        }
                        CurrencyStatus::Outdated => failures.push(format!(
                            "chromeos OS version '{raw_os}' is older than latest or previous (N / N-1); decided by {provenance} (ISM-1407)"
                        )),
                        CurrencyStatus::NoPublishedCurrencyRule => gaps.push(format!(
                            "chromeos OS version '{raw_os}' has no published N / N-1 release currency rule ({provenance}); add an override under {} on this test's Settings page",
                            OS_RELEASE_CURRENCY_OVERRIDES.key
                        )),
                        CurrencyStatus::Unknown => gaps.push(format!(
                            "chromeos OS version '{raw_os}' is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page",
                            OS_RELEASE_CURRENCY_OVERRIDES.key
                        )),
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank or unparseable OS version".to_owned());
                }
            }

            match devices::parse_last_sync(device.last_sync.as_deref(), run.finished_at) {
                Some(ts) => {
                    oldest_last_sync = Some(oldest_last_sync.map_or(ts, |prev| prev.min(ts)));
                    if let Some(max_days) = max_sync_age_days {
                        let age = run.finished_at.signed_duration_since(ts);
                        if age > TimeDelta::days(i64::from(max_days)) {
                            gaps.push(format!(
                                "lastSync {} is {} days old",
                                ts.format("%-d %b %Y"),
                                age.num_days()
                            ));
                        }
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank, future, or unparseable lastSync".to_owned());
                }
            }

            if missing_any {
                missing_telemetry = missing_telemetry.saturating_add(1);
            }
            if !gaps.is_empty() {
                resources.invalidate();
            }
            let id = device.device_id.trim();
            if !failures.is_empty() {
                resources.add("chromeos", &device.device_id, None);
                failing_obs.push(obs(
                    run,
                    format!("device-fail-chromeos-{id}"),
                    "Device OS older than N / N-1",
                    format!("chromeos device {id}: {}.", failures.join("; ")),
                    format!("{CHROMEOS_SOURCE}, device {id}"),
                ));
            } else if !gaps.is_empty() {
                gap_obs.push(obs(
                    run,
                    format!("device-gap-chromeos-{id}"),
                    "Device telemetry or release-currency gap",
                    format!("chromeos device {id}: {}.", gaps.join("; ")),
                    format!("{CHROMEOS_SOURCE}, device {id}"),
                ));
            }
        }
    }

    if let Ok(list) = &reading.devices.mobile {
        for device in list {
            if device.status_unstated() {
                active_mobile = active_mobile.saturating_add(1);
                missing_telemetry = missing_telemetry.saturating_add(1);
                resources.invalidate();
                gap_obs.push(status_gap(
                    run,
                    "mobile",
                    &device.resource_id,
                    MOBILE_SOURCE,
                ));
                continue;
            }
            if !device.active() {
                inactive_mobile = inactive_mobile.saturating_add(1);
                continue;
            }
            active_mobile = active_mobile.saturating_add(1);
            let mut failures = Vec::new();
            let mut gaps = Vec::new();
            let mut missing_any = false;

            let observed_label = device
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
            match devices::parse_mobile_os_version(
                device.os.as_deref(),
                device.release_version.as_deref(),
                device.device_type.as_deref(),
            ) {
                Some(ver) => {
                    let ver_str = format_os_version(ver.major, ver.minor);
                    let decision = catalog.evaluate_gws_device_currency(
                        ver.platform.as_str(),
                        &ver_str,
                        run_date,
                        &overrides,
                    );
                    let provenance = decision.provenance_summary();
                    observed_versions
                        .entry((ver.platform, ver.major, ver.minor))
                        .or_insert_with(|| {
                            let baseline = if matches!(
                                decision.provenance,
                                CurrencyProvenance::WorkspaceOverride { .. }
                            ) {
                                catalog.evaluate_gws_device_currency(
                                    ver.platform.as_str(),
                                    &ver_str,
                                    run_date,
                                    &no_overrides,
                                )
                            } else {
                                decision.clone()
                            };
                            let (
                                catalog_entry_id,
                                catalog_release_currency,
                                catalog_no_published_currency_rule,
                            ) = catalog_currency_metadata_from_decision(&baseline);
                            RecordedOsCurrencyVersion {
                                platform: ver.platform,
                                major: ver.major,
                                minor: ver.minor,
                                catalog_entry_id,
                                catalog_release_currency,
                                catalog_no_published_currency_rule,
                            }
                        });
                    match decision.status {
                        CurrencyStatus::Current => {
                            let entry = supported_provenance
                                .entry((ver.platform, ver.major, ver.minor))
                                .or_insert_with(|| (0, provenance.clone()));
                            entry.0 = entry.0.saturating_add(1);
                        }
                        CurrencyStatus::Outdated => failures.push(format!(
                            "{} OS version '{observed_label}' is older than latest or previous (N / N-1); decided by {provenance} (ISM-1407)",
                            ver.platform
                        )),
                        CurrencyStatus::NoPublishedCurrencyRule => gaps.push(format!(
                            "{} OS version '{observed_label}' has no published N / N-1 release currency rule ({provenance}); add an override under {} on this test's Settings page",
                            ver.platform, OS_RELEASE_CURRENCY_OVERRIDES.key
                        )),
                        CurrencyStatus::Unknown => gaps.push(format!(
                            "{} OS version '{observed_label}' is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page",
                            ver.platform, OS_RELEASE_CURRENCY_OVERRIDES.key
                        )),
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank or unparseable OS version".to_owned());
                }
            }

            match devices::parse_last_sync(device.last_sync.as_deref(), run.finished_at) {
                Some(ts) => {
                    oldest_last_sync = Some(oldest_last_sync.map_or(ts, |prev| prev.min(ts)));
                    if let Some(max_days) = max_sync_age_days {
                        let age = run.finished_at.signed_duration_since(ts);
                        if age > TimeDelta::days(i64::from(max_days)) {
                            gaps.push(format!(
                                "lastSync {} is {} days old",
                                ts.format("%-d %b %Y"),
                                age.num_days()
                            ));
                        }
                    }
                }
                None => {
                    missing_any = true;
                    gaps.push("blank, future, or unparseable lastSync".to_owned());
                }
            }

            if missing_any {
                missing_telemetry = missing_telemetry.saturating_add(1);
            }
            if !gaps.is_empty() {
                resources.invalidate();
            }
            let id = device.resource_id.trim();
            if !failures.is_empty() {
                resources.add("mobile", &device.resource_id, None);
                failing_obs.push(obs(
                    run,
                    format!("device-fail-mobile-{id}"),
                    "Device OS older than N / N-1",
                    format!("mobile device {id}: {}.", failures.join("; ")),
                    format!("{MOBILE_SOURCE}, device {id}"),
                ));
            } else if !gaps.is_empty() {
                gap_obs.push(obs(
                    run,
                    format!("device-gap-mobile-{id}"),
                    "Device telemetry or release-currency gap",
                    format!("mobile device {id}: {}.", gaps.join("; ")),
                    format!("{MOBILE_SOURCE}, device {id}"),
                ));
            }
        }
    }

    let inputs = DeviceOsCurrencyInputs {
        catalog_version: catalog.catalog_version.clone(),
        chromeos_read,
        mobile_read,
        active_chromeos,
        active_mobile,
        missing_telemetry,
        oldest_last_sync,
        observed_versions: observed_versions.into_values().collect(),
    };
    let outcome = device_os_currency_outcome(&inputs, settings, run.finished_at);
    let total_active = active_chromeos.saturating_add(active_mobile);

    facts.push(obs(
        run,
        "summary".to_owned(),
        "Managed ChromeOS and mobile devices",
        format!(
            "{active_chromeos} active ChromeOS ({inactive_chromeos} inactive) and {active_mobile} active mobile ({inactive_mobile} inactive) devices inspected; {} older than N / N-1, {} with telemetry or release-currency gaps.",
            failing_obs.len(),
            gap_obs.len(),
        ),
        format!("{CHROMEOS_SOURCE}; {MOBILE_SOURCE}"),
    ));
    facts.extend(failing_obs);
    facts.extend(gap_obs);
    for ((platform, major, minor), (count, provenance)) in supported_provenance {
        let ver_str = format_os_version(major, minor);
        let noun = if count == 1 { "device" } else { "devices" };
        let source = if platform == OsPlatform::ChromeOs {
            CHROMEOS_SOURCE
        } else {
            MOBILE_SOURCE
        };
        facts.push(obs(
            run,
            format!("device-os-provenance-{}-{ver_str}", platform.as_str()),
            "Release currency provenance",
            format!(
                "{platform} {ver_str} ({count} {noun}): latest or previous (N / N-1) OS release; decided by {provenance}."
            ),
            source.to_owned(),
        ));
    }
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
    if outcome == Outcome::InsufficientEvidence
        && chromeos_read
        && mobile_read
        && total_active > 0
        && max_sync_age_days.is_none()
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        blocking_settings.push(MAX_SYNC_AGE_DAYS.key);
        facts.push(setting_missing(
            run,
            format!(
                "{} must be configured on this test's page before N / N-1 OS release currency compliance can pass.",
                MAX_SYNC_AGE_DAYS.label
            ),
        ));
    }

    let result = CheckResult::new(
        make_collection(
            run,
            CHROMEOS_MOBILE_OS_RELEASE_CURRENCY,
            DEVICE_EOL_COLLECTOR_VERSION,
            coverage,
        ),
        outcome,
        facts,
        format!(
            "OS N / N-1 release currency compliance (ISM-1407) for {total_active} active managed devices in Google Workspace {customer}."
        ),
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());
    resources.attach(run.workspace, within_export(run, result))
}

/// A device whose status Google left out: it may be in use, so it is counted and left undecided.
fn status_gap(run: &Run<'_>, class: &str, device: &str, source: &str) -> Observation {
    let id = device.trim();
    obs(
        run,
        format!("device-gap-{class}-{id}"),
        "Device telemetry or lifecycle gap",
        format!("{class} device {id}: Google left out whether the device is active."),
        format!("{source}, device {id}"),
    )
}

fn chrome_reports_result(
    run: &Run<'_>,
    reading: &EssentialEightReading,
    settings: &Settings,
) -> CheckResult {
    let customer = run.customer;
    let catalog = lifecycle_catalog::shipped();
    let snapshot = match &reading.chrome_reports {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let inputs = ChromeReportsV2Inputs::unread(catalog.catalog_version.clone());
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

    let run_date = run.finished_at.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES_KEY);
    let no_overrides = BTreeMap::new();
    let params = chrome_reports::Parameters {
        supported_chrome_major_versions: None,
        unsupported_extension_ids: listed(settings, UNSUPPORTED_EXTENSION_IDS.key)
            .map(|ids| ids.into_iter().collect()),
    };
    let evaluation = chrome_reports::evaluate(snapshot, &params);

    let mut observed_majors: BTreeMap<u32, RecordedChromeMajor> = BTreeMap::new();
    let mut supported_browser_provenance: BTreeMap<u32, (u64, String)> = BTreeMap::new();
    let mut unsupported_browser_obs: Vec<Observation> = Vec::new();
    let mut unmapped_browser_obs: Vec<Observation> = Vec::new();
    for (idx, entry) in snapshot
        .browser_versions
        .iter()
        .filter(|e| e.count > 0)
        .enumerate()
    {
        if let Some(major) = chrome_reports::parse_chrome_major_version(&entry.version) {
            let decision = catalog.evaluate_gws_chrome(major, run_date, &overrides);
            let provenance = decision.provenance_summary();
            observed_majors.entry(major).or_insert_with(|| {
                let baseline = if matches!(
                    decision.provenance,
                    DecisionProvenance::WorkspaceOverride { .. }
                ) {
                    catalog.evaluate_gws_chrome(major, run_date, &no_overrides)
                } else {
                    decision.clone()
                };
                let (catalog_entry_id, catalog_end_of_support_date, catalog_no_published_end_date) =
                    catalog_metadata_from_decision(&baseline);
                RecordedChromeMajor {
                    major,
                    catalog_entry_id,
                    catalog_end_of_support_date,
                    catalog_no_published_end_date,
                }
            });
            match decision.status {
                SupportStatus::Supported => {
                    let prov_entry = supported_browser_provenance
                        .entry(major)
                        .or_insert_with(|| (0, provenance.clone()));
                    prov_entry.0 = prov_entry.0.saturating_add(entry.count);
                }
                SupportStatus::Unsupported => {
                    unsupported_browser_obs.push(obs(
                        run,
                        format!("browser-unsupported-{idx}-{major}"),
                        "Unsupported Chrome browser version",
                        format!(
                            "Chrome {} (major {major}, channel {}, system {}) has {} active installs past vendor end-of-support as of {run_date}; decided by {provenance} (ISM-1704).",
                            entry.version.trim(),
                            entry.channel.as_deref().unwrap_or("unspecified"),
                            entry.system.as_deref().unwrap_or("unspecified"),
                            entry.count,
                        ),
                        CHROME_REPORTS_SOURCE.to_owned(),
                    ));
                }
                SupportStatus::NoPublishedEndDate | SupportStatus::Unknown => {
                    unmapped_browser_obs.push(obs(
                        run,
                        format!("browser-unmapped-{idx}-{major}"),
                        "Unmapped Chrome browser version",
                        format!(
                            "Chrome {} (major {major}, channel {}, system {}) has {} active installs and no published end-of-support date in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                            entry.version.trim(),
                            entry.channel.as_deref().unwrap_or("unspecified"),
                            entry.system.as_deref().unwrap_or("unspecified"),
                            entry.count,
                            CHROME_SUPPORT_DATE_OVERRIDES.key,
                        ),
                        CHROME_REPORTS_SOURCE.to_owned(),
                    ));
                }
            }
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
    let inputs = ChromeReportsV2Inputs {
        catalog_version: catalog.catalog_version.clone(),
        read: true,
        total_active_browsers: evaluation.total_active_browsers,
        observed_majors: observed_majors.into_values().collect(),
        unparseable_versions: evaluation.unparseable_versions.len(),
        active_app_count: evaluation.active_app_count,
        active_extension_count: evaluation.active_extension_count,
        matched_unsupported_extensions,
        flash_player_apps,
        count_overflow: evaluation.count_overflow,
    };
    let outcome = chrome_reports_v2_outcome(&inputs, settings, run.finished_at);

    let mut facts = vec![obs(
        run,
        "summary".to_owned(),
        "Managed Chrome browsers and extensions",
        format!(
            "{} active managed Chrome browser installs across {} version groups and {} active extensions inspected; {} unsupported browser entries, {} unmapped browser entries, {} flagged apps/extensions.",
            evaluation.total_active_browsers,
            snapshot.browser_versions.len(),
            evaluation.active_extension_count,
            unsupported_browser_obs.len(),
            unmapped_browser_obs.len(),
            evaluation.flagged_apps.len(),
        ),
        CHROME_REPORTS_SOURCE.to_owned(),
    )];
    if evaluation.total_active_browsers == 0 {
        facts.push(obs(
            run,
            "evidence-gap-browsers".to_owned(),
            "Evidence gap",
            "Google Workspace reported no managed Chrome browser. Either none is enrolled, or Managed browser reporting is off in the Admin console (Chrome browser, Settings), which hides enrolled browsers from this test.".to_owned(),
            CHROME_REPORTS_SOURCE.to_owned(),
        ));
    }
    // Version counts identify no individual installation. Only app-only failures
    // can be scoped to a stable Chrome app ID.
    let mut resources = super::Failures::new(
        unsupported_browser_obs.is_empty()
            && unmapped_browser_obs.is_empty()
            && evaluation.unparseable_versions.is_empty()
            && evaluation.total_active_browsers > 0
            && !evaluation.missing_unsupported_extensions_setting,
    );
    facts.extend(unsupported_browser_obs);
    facts.extend(unmapped_browser_obs);
    for (major, (count, provenance)) in supported_browser_provenance {
        let noun = if count == 1 { "install" } else { "installs" };
        facts.push(obs(
            run,
            format!("browser-provenance-{major}"),
            "Chrome browser lifecycle provenance",
            format!(
                "Chrome major {major} ({count} active {noun}): vendor-supported as of {run_date}; decided by {provenance}."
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
        resources.add("chrome-app", &app.app_id, app.display_name.as_deref());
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
    if outcome == Outcome::InsufficientEvidence
        && evaluation.total_active_browsers > 0
        && !evaluation.count_overflow
        && evaluation.missing_unsupported_extensions_setting
    {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
        blocking_settings.push(UNSUPPORTED_EXTENSION_IDS.key);
        facts.push(setting_missing(
            run,
            format!(
                "{} must be configured (or confirmed none) on this test's page before Chrome browser and extension support compliance can pass.",
                UNSUPPORTED_EXTENSION_IDS.label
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
        outcome,
        facts,
        format!(
            "Managed Chrome browser versions and extensions ({} active installs) in Google Workspace {customer}.",
            evaluation.total_active_browsers
        ),
    )
    .with_blocking_settings(blocking_settings)
    .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
    .with_settings(settings.clone());
    resources.attach(run.workspace, within_export(run, result))
}

/// Evaluates all four Essential Eight Google Workspace rules for one collection run.
pub fn results(
    run: &Run<'_>,
    reading: &EssentialEightReading,
    settings: &EssentialEightTestSettings,
) -> [CheckResult; 4] {
    [
        chrome_policies_result(run, reading, &settings.chrome_policies),
        device_os_eol_result(run, reading, &settings.device_os_eol),
        chrome_reports_result(run, reading, &settings.chrome_reports),
        device_os_currency_result(run, reading, &settings.device_os_currency),
    ]
}

#[cfg(test)]
mod tests;
