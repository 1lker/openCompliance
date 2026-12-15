//! ISM control references, unset operator threshold markers, and documented Google API protocol
//! constants for Google Workspace Essential Eight tests.
//!
//! Every ISM control citation quotes the pack `au-essential-eight-2023-11-ism-2026.09.4`
//! verbatim. Where the ISM control text states no numeric threshold, window, or fixed vendor list,
//! the default stays `None` (unset) so the rule returns insufficient evidence until an operator
//! configures it rather than inventing a number.

/// ASD ISM Essential Eight framework pack edition cited by every constant in this module.
pub const ISM_PACK_EDITION: &str = "au-essential-eight-2023-11-ism-2026.09.4";

// ---------------------------------------------------------------------------
// E8-UH: User application hardening (google-workspace.chrome-browser-policies)
// ---------------------------------------------------------------------------

/// `ISM-1412` (E8-UH, ML2/ML3): "Harden web browsers using ASD and vendor guidance".
/// Web browsers must be hardened using both ASD and vendor security baselines, with the more
/// restrictive setting taking precedence on conflicts.
pub const ISM_1412_ID: &str = "ISM-1412";
pub const ISM_1412_TEXT: &str = "Harden web browsers using ASD and vendor guidance";

/// `ISM-1412` names no fixed list of Chrome policy schemas; each organisation selects its
/// ASD/vendor baseline profile. Left unset so operators confirm their required schema list.
pub const ISM_1412_DEFAULT_REQUIRED_POLICY_SCHEMAS: Option<&[&str]> = None;

/// `ISM-1485` (E8-UH, ML1/ML2/ML3): "Block web advertisements in web browsers".
/// Web browsers must be configured so they do not process web advertisements originating from the
/// internet.
pub const ISM_1485_ID: &str = "ISM-1485";
pub const ISM_1485_TEXT: &str = "Block web advertisements in web browsers";

/// `ISM-1485` names no specific ad-blocking browser extension ID, and Chrome's native
/// `AdsSettingForIntrusiveAdsSites` blocks only intrusive ads rather than all web advertisements.
/// Left unset so operators specify their approved force-installed ad-blocker extension ID(s).
pub const ISM_1485_DEFAULT_AD_BLOCKER_EXTENSION_IDS: Option<&[&str]> = None;

/// `ISM-1486` (E8-UH, ML1/ML2/ML3): "Block Java processing from the internet in web browsers".
/// Web browsers must be prevented from processing Java applets or Java content originating from
/// the internet.
pub const ISM_1486_ID: &str = "ISM-1486";
pub const ISM_1486_TEXT: &str = "Block Java processing from the internet in web browsers";

/// `ISM-1585` (E8-UH, ML1/ML2/ML3): "Prevent users from changing web browser security settings".
/// Web browser security settings must be enforced so human users cannot alter them.
pub const ISM_1585_ID: &str = "ISM-1585";
pub const ISM_1585_TEXT: &str = "Prevent users from changing web browser security settings";

// ---------------------------------------------------------------------------
// E8-PO: Patch operating systems (google-workspace.chromeos-mobile-os-eol)
// ---------------------------------------------------------------------------

/// `ISM-1407` (E8-PO, ML3): "Use latest or previous operating system release".
/// Operating systems across endpoints, servers, and devices must run either the latest vendor
/// release or the immediately preceding release (N or N-1).
pub const ISM_1407_ID: &str = "ISM-1407";
pub const ISM_1407_TEXT: &str = "Use latest or previous operating system release";

/// `ISM-1407` does not hardcode vendor version numbers (N and N-1 move with each vendor release).
/// Left unset until an operator or maintained release feed supplies supported N/N-1 versions.
pub const ISM_1407_DEFAULT_SUPPORTED_OS_RELEASES: Option<&[&str]> = None;

/// `ISM-1501` (E8-PO, ML1/ML2/ML3): "Replace vendor-unsupported operating systems".
/// Operating systems that have reached vendor end-of-support must be removed or replaced with
/// supported operating systems.
pub const ISM_1501_ID: &str = "ISM-1501";
pub const ISM_1501_TEXT: &str = "Replace vendor-unsupported operating systems";

/// Neither `ISM-1407` nor `ISM-1501` states a maximum age in days for device `lastSync`
/// telemetry. Left unset so operators decide what sync age counts as current rather than
/// inventing a staleness window.
pub const ISM_1407_1501_DEFAULT_MAX_SYNC_AGE_DAYS: Option<u16> = None;

// ---------------------------------------------------------------------------
// E8-PA: Patch applications (google-workspace.chrome-browser-version-extensions)
// ---------------------------------------------------------------------------

/// `ISM-1704` (E8-PA, ML1/ML2/ML3): "Remove unsupported browsers, office suites, email clients,
/// PDF apps, Flash, and security products".
/// Office productivity suites, web browsers and their extensions, email clients, PDF applications,
/// Adobe Flash Player, and security products no longer supported by vendors must be removed.
pub const ISM_1704_ID: &str = "ISM-1704";
pub const ISM_1704_TEXT: &str = "Remove unsupported browsers, office suites, email clients, PDF apps, Flash, and security products";

/// `ISM-1704` does not state a fixed Chrome major version number (Google's supported Chrome
/// release floor advances every release cycle). Left unset until an operator sets it.
pub const ISM_1704_DEFAULT_SUPPORTED_CHROME_MAJOR_VERSIONS: Option<&[u32]> = None;

/// `ISM-1704` names no fixed list of unsupported Chrome extension IDs (beyond Adobe Flash Player,
/// which reached vendor end-of-life globally and always fails). Left unset until an operator
/// configures flagged extension IDs or confirms none.
pub const ISM_1704_DEFAULT_UNSUPPORTED_EXTENSION_IDS: Option<&[&str]> = None;

// ---------------------------------------------------------------------------
// Documented Google API protocol & schema identifiers
// ---------------------------------------------------------------------------

/// Google Chrome Policy API v1 origin:
/// <https://developers.google.com/chrome/policy/reference/rest/v1/customers.policies/resolve>.
pub(crate) const CHROME_POLICY_ORIGIN: &str = "https://chromepolicy.googleapis.com/";

/// Google Chrome Management API v1 origin:
/// <https://developers.google.com/chrome/management/reference/rest/v1/customers.reports/countChromeVersions>.
pub(crate) const CHROME_MANAGEMENT_ORIGIN: &str = "https://chromemanagement.googleapis.com/";

/// Maximum page size for Admin SDK `chromeosdevices.list`:
/// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/chromeosdevices/list>.
pub(crate) const CHROMEOS_DEVICES_PAGE_SIZE: &str = "300";

/// Maximum page size for Admin SDK `mobiledevices.list`:
/// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/mobiledevices/list>.
pub(crate) const MOBILE_DEVICES_PAGE_SIZE: &str = "100";

/// Page size for Chrome Policy API `customers.policies.resolve`:
/// <https://developers.google.com/chrome/policy/reference/rest/v1/customers.policies/resolve>.
pub(crate) const CHROME_POLICY_PAGE_SIZE: u32 = 100;

/// Page size for Chrome Management API `reports:countChromeVersions` and
/// `reports:countInstalledApps`:
/// <https://developers.google.com/chrome/management/reference/rest/v1/customers.reports/countChromeVersions>.
pub(crate) const CHROME_REPORTS_PAGE_SIZE: &str = "100";

/// Chrome Web Store extension ID length: 32 lowercase characters in `a..=p`.
pub(crate) const CHROME_EXTENSION_ID_LEN: usize = 32;

/// Prefix of mandatory Chrome user/browser policy schemas in the Chrome Policy API:
/// <https://developers.google.com/chrome/policy/guides/policy-schemas>.
pub(crate) const CHROME_USERS_SCHEMA_PREFIX: &str = "chrome.users.";

/// Prefix of recommended (user-overridable) Chrome policy schemas in the Chrome Policy API.
/// Policies under this prefix do not lock security settings against human user changes
/// (`ISM-1585`).
pub(crate) const CHROME_USERS_RECOMMENDED_PREFIX: &str = "chrome.users.recommended.";

/// Chrome Policy API `policySchemaFilter` wildcards are leaf-only: `chrome.users.*` resolves
/// direct `chrome.users.<Leaf>` schemas only and does NOT match sub-namespaces such as
/// `chrome.users.apps.*` or `chrome.users.recommended.*`:
/// <https://developers.google.com/chrome/policy/guides/view-policy-values>.
pub(crate) const CHROME_USERS_SCHEMA_FILTER: &str = "chrome.users.*";
pub(crate) const CHROME_USERS_APPS_SCHEMA_FILTER: &str = "chrome.users.apps.*";
pub(crate) const CHROME_USERS_RECOMMENDED_SCHEMA_FILTER: &str = "chrome.users.recommended.*";

/// Core Chrome Policy API namespaces always resolved for every organizational unit.
pub(crate) const CHROME_POLICY_CORE_SCHEMA_FILTERS: [&str; 3] = [
    CHROME_USERS_SCHEMA_FILTER,
    CHROME_USERS_APPS_SCHEMA_FILTER,
    CHROME_USERS_RECOMMENDED_SCHEMA_FILTER,
];

// Documented Chrome Policy API v1 schema names for E8-UH checks:
// <https://developers.google.com/chrome/policy/reference/rest/v1/customers.policies/resolve>.
// Enum strings documented by Google's Chrome Policy schema reference:
// - `chrome.users.SafeBrowsingProtectionLevel`: `safeBrowsingProtectionLevel` =
//   `NO_PROTECTION` (0) | `STANDARD_PROTECTION` (1) | `ENHANCED_PROTECTION` (2)
// - `chrome.users.SitePerProcess`: `sitePerProcess` = bool
// - `chrome.users.AdsSettingForIntrusiveAdsSites`: `adsSettingForIntrusiveAdsSites` =
//   `ALLOW_ADS` (1) | `BLOCK_ADS` (2)
// - `chrome.users.ExtensionSettings`: `extensionSettings["*"]["installation_mode"]` =
//   `blocked` | `removed`; per-extension `force_installed`
// - `chrome.users.apps.InstallType`: `additionalTargetKeys["app_id"]` (`chrome:<id>`),
//   `appInstallType` = `FORCED` | `FORCED_AND_PIN_TO_TOOLBAR`
pub const SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL: &str = "chrome.users.SafeBrowsingProtectionLevel";
pub(crate) const SCHEMA_SAFE_BROWSING_ENABLED: &str = "chrome.users.SafeBrowsingEnabled";
pub const SCHEMA_SITE_PER_PROCESS: &str = "chrome.users.SitePerProcess";
pub const SCHEMA_ADS_INTRUSIVE: &str = "chrome.users.AdsSettingForIntrusiveAdsSites";
pub const SCHEMA_EXTENSION_BLOCKLIST: &str = "chrome.users.ExtensionInstallBlocklist";
pub const SCHEMA_EXTENSION_FORCELIST: &str = "chrome.users.ExtensionInstallForcelist";
pub(crate) const SCHEMA_EXTENSION_SETTINGS: &str = "chrome.users.ExtensionSettings";
pub(crate) const SCHEMA_APPS_INSTALL_TYPE: &str = "chrome.users.apps.InstallType";
pub(crate) const SCHEMA_ALLOW_OUTDATED_PLUGINS: &str = "chrome.users.AllowOutdatedPlugins";
pub(crate) const SCHEMA_ALWAYS_AUTHORIZE_PLUGINS: &str = "chrome.users.AlwaysAuthorizePlugins";
pub(crate) const SCHEMA_DEFAULT_PLUGINS_SETTING: &str = "chrome.users.DefaultPluginsSetting";

/// Core browser security policy schemas enforced by `google-workspace.chrome-browser-policies`.
/// Setting any of these (or an operator `required_policy_schemas` entry) as recommended-only
/// rather than mandatory violates `ISM-1585`, whereas non-security UX recommendations do not.
pub(crate) const CHROME_POLICY_CORE_SECURITY_SCHEMAS: [&str; 11] = [
    SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
    SCHEMA_SAFE_BROWSING_ENABLED,
    SCHEMA_SITE_PER_PROCESS,
    SCHEMA_ADS_INTRUSIVE,
    SCHEMA_EXTENSION_BLOCKLIST,
    SCHEMA_EXTENSION_FORCELIST,
    SCHEMA_EXTENSION_SETTINGS,
    SCHEMA_APPS_INSTALL_TYPE,
    SCHEMA_ALLOW_OUTDATED_PLUGINS,
    SCHEMA_ALWAYS_AUTHORIZE_PLUGINS,
    SCHEMA_DEFAULT_PLUGINS_SETTING,
];

/// Documented Chromium Component Updater IDs for Adobe Flash Player (globally EOL under
/// `ISM-1704`):
/// - `mimojjlkmoijpicakmndhoigimigcmbb`: Desktop PepperFlash (`PEPPER_FLASH`)
/// - `ckjlcfmdbdglblbjglepgnoekdnkoklc`: ChromeOS PepperFlash (`PEPPER_FLASH_CHROMEOS`)
pub(crate) const FLASH_PLAYER_COMPONENT_IDS: [&str; 2] = [
    "mimojjlkmoijpicakmndhoigimigcmbb",
    "ckjlcfmdbdglblbjglepgnoekdnkoklc",
];
