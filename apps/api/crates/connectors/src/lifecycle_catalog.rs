//! Versioned operating-system and managed-runtime end-of-support catalog.
//!
//! Shipped data lives in `apps/api/lifecycle-catalog/lifecycle-catalog.json`. Every
//! `endOfSupportDate` and `noPublishedEndDateReason` comes solely from the vendor's own lifecycle
//! page; startup validation (`require_valid`) refuses any entry whose `sourceUrl` leaves its
//! vendor's allowlisted domain(s), violates `endOfSupportDate` / `noPublishedEndDateReason`
//! mutual exclusion, has a `dateRead` later than `catalogVersion`, or introduces an ambiguous
//! lookup key.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    error::Error,
    fmt,
    sync::OnceLock,
};

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../lifecycle-catalog/lifecycle-catalog.json"
));

/// Supported schema format version of `lifecycle-catalog.json`.
pub const FORMAT_VERSION: u32 = 1;

const MAX_SLUG_LEN: usize = 160;
const MAX_TEXT_CHARS: usize = 2000;
const MAX_URL_CHARS: usize = 2048;
const HTTPS_PREFIX: &str = "https://";
/// Platform name of managed ChromeOS devices, the only entries that carry a `stableDate`.
const CHROMEOS_PLATFORM: &str = "chromeos";

/// Official vendor domain allowlist enforced on every catalog entry's `sourceUrl`.
///
/// Each `(vendor_slug, domains)` entry permits exact domain matches and `.`-prefixed subdomains
/// of the vendor's own lifecycle site only. Third-party aggregators are never permitted.
pub const VENDOR_DOMAINS: &[(&str, &[&str])] = &[
    ("adoptium", &["adoptium.net"]),
    ("almalinux", &["almalinux.org"]),
    ("amazon", &["aws.amazon.com"]),
    ("apache", &["tomcat.apache.org"]),
    ("apple", &["support.apple.com"]),
    ("canonical", &["ubuntu.com"]),
    ("centos", &["centos.org"]),
    ("debian", &["debian.org"]),
    ("fedora", &["fedoraproject.org"]),
    ("flatcar", &["flatcar.org"]),
    ("golang", &["go.dev"]),
    (
        "google",
        &[
            "cloud.google.com",
            "chromiumdash.appspot.com",
            "source.android.com",
        ],
    ),
    (
        "microsoft",
        &["learn.microsoft.com", "dotnet.microsoft.com"],
    ),
    ("nodejs", &["nodejs.org"]),
    ("opensuse", &["opensuse.org"]),
    ("oracle", &["oracle.com"]),
    ("php", &["php.net"]),
    ("python", &["devguide.python.org"]),
    ("redhat", &["redhat.com"]),
    ("rocky", &["rockylinux.org"]),
    ("ruby", &["ruby-lang.org"]),
    ("suse", &["suse.com"]),
];

/// Cloud or directory service scope for a lifecycle catalog entry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleService {
    AwsSsm,
    GoogleCloudVm,
    GoogleCloudRuntime,
    AzureVm,
    AzureRuntime,
    EntraDevice,
    GoogleWorkspaceDevice,
    GoogleWorkspaceChrome,
}

impl LifecycleService {
    /// True for operating-system inventory services that participate in ISM-1407 (N / N-1
    /// release currency) in addition to ISM-1501 (vendor end-of-support).
    pub const fn is_os_service(self) -> bool {
        matches!(
            self,
            Self::AwsSsm
                | Self::GoogleCloudVm
                | Self::AzureVm
                | Self::EntraDevice
                | Self::GoogleWorkspaceDevice
        )
    }
}

/// Release currency of an operating system relative to its vendor's latest (N) and previous
/// (N-1) releases for Essential Eight ISM-1407 (ML3).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseCurrency {
    /// Latest vendor release in its release track (N).
    Latest,
    /// Immediately preceding vendor release in its release track (N-1).
    Previous,
    /// Older than the previous vendor release (N-2 or earlier).
    Older,
}

impl ReleaseCurrency {
    /// Parses a canonical release-currency label (`latest`, `previous`, or `older`, ASCII
    /// case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("latest") {
            Some(Self::Latest)
        } else if raw.eq_ignore_ascii_case("previous") {
            Some(Self::Previous)
        } else if raw.eq_ignore_ascii_case("older") {
            Some(Self::Older)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latest => "latest",
            Self::Previous => "previous",
            Self::Older => "older",
        }
    }
}

impl fmt::Display for ReleaseCurrency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How an entry's `version` matches an observed platform or runtime version string.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionMatch {
    Exact,
    Prefix,
}

/// One vendor-sourced operating-system or managed-runtime support entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LifecycleEntry {
    pub id: String,
    pub service: LifecycleService,
    pub vendor: String,
    pub platform: String,
    pub platform_aliases: Vec<String>,
    pub version: String,
    pub version_match: VersionMatch,
    pub image_family: Option<String>,
    pub licenses: Vec<String>,
    pub end_of_support_date: Option<NaiveDate>,
    pub no_published_end_date_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_currency: Option<ReleaseCurrency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_release_currency_reason: Option<String>,
    /// Day the vendor's schedule puts this ChromeOS release on the Stable channel. Which release
    /// is latest or previous follows from these dates on the day of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_date: Option<NaiveDate>,
    pub source_url: String,
    pub date_read: NaiveDate,
}

/// The versioned lifecycle catalog shipped on disk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LifecycleCatalog {
    pub format_version: u32,
    pub catalog_version: String,
    pub note: String,
    pub entries: Vec<LifecycleEntry>,
}

/// Support verdict for one observed server OS or managed runtime on a given UTC run date.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportStatus {
    Supported,
    Unsupported,
    NoPublishedEndDate,
    Unknown,
}

/// Which source decided the support status of one observed server OS or managed runtime.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum DecisionProvenance {
    WorkspaceOverride {
        key: String,
        end_of_support_date: NaiveDate,
    },
    LifecycleCatalog {
        catalog_version: String,
        entry_id: String,
        end_of_support_date: Option<NaiveDate>,
        source_url: String,
        date_read: NaiveDate,
        #[serde(skip_serializing_if = "Option::is_none")]
        no_published_end_date_reason: Option<String>,
    },
    Unmapped {
        catalog_version: String,
    },
}

impl DecisionProvenance {
    /// Formats a concise human-readable provenance clause naming whether the versioned lifecycle
    /// catalog or a workspace override decided the item.
    pub fn summary(&self) -> String {
        match self {
            Self::WorkspaceOverride {
                key,
                end_of_support_date,
            } => format!(
                "workspace override (support_date_overrides, key {key}, end-of-support {end_of_support_date})"
            ),
            Self::LifecycleCatalog {
                catalog_version,
                entry_id,
                end_of_support_date: Some(date),
                ..
            } => {
                format!("lifecycle catalog v{catalog_version} ({entry_id}, end-of-support {date})")
            }
            Self::LifecycleCatalog {
                catalog_version,
                entry_id,
                end_of_support_date: None,
                ..
            } => {
                format!("lifecycle catalog v{catalog_version} ({entry_id}, no published end date)")
            }
            Self::Unmapped { catalog_version } => {
                format!("unmapped in lifecycle catalog v{catalog_version}")
            }
        }
    }
}

/// Combined support status and provenance returned by the lifecycle evaluators.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleDecision {
    pub status: SupportStatus,
    pub provenance: DecisionProvenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_license: Option<String>,
}

impl LifecycleDecision {
    /// Concise human-readable provenance string for check observations.
    pub fn provenance_summary(&self) -> String {
        match &self.matched_license {
            Some(license) => format!("{} [license: {license}]", self.provenance.summary()),
            None => self.provenance.summary(),
        }
    }
}

/// Release-currency verdict for one observed OS under Essential Eight ISM-1407 (ML3).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrencyStatus {
    /// Latest (N) or previous (N-1) vendor release.
    Current,
    /// Older than N-1 (N-2 or earlier).
    Outdated,
    /// Vendor publishes no fixed N / N-1 major release track (e.g. rolling streams).
    NoPublishedCurrencyRule,
    /// Platform/version not present in the catalog.
    Unknown,
}

/// Which source decided the N / N-1 release currency of one observed operating system.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum CurrencyProvenance {
    WorkspaceOverride {
        key: String,
        release_currency: ReleaseCurrency,
    },
    LifecycleCatalog {
        catalog_version: String,
        entry_id: String,
        release_currency: Option<ReleaseCurrency>,
        source_url: String,
        date_read: NaiveDate,
        #[serde(skip_serializing_if = "Option::is_none")]
        no_release_currency_reason: Option<String>,
    },
    Unmapped {
        catalog_version: String,
    },
}

impl CurrencyProvenance {
    /// Formats a concise human-readable provenance clause naming whether the versioned lifecycle
    /// catalog or a workspace override decided the item's ISM-1407 release currency.
    pub fn summary(&self) -> String {
        match self {
            Self::WorkspaceOverride {
                key,
                release_currency,
            } => format!(
                "workspace override (release_currency_overrides, key {key}, release currency {release_currency})"
            ),
            Self::LifecycleCatalog {
                catalog_version,
                entry_id,
                release_currency: Some(currency),
                ..
            } => format!(
                "lifecycle catalog v{catalog_version} ({entry_id}, release currency {currency})"
            ),
            Self::LifecycleCatalog {
                catalog_version,
                entry_id,
                release_currency: None,
                ..
            } => format!(
                "lifecycle catalog v{catalog_version} ({entry_id}, no published N/N-1 release rule)"
            ),
            Self::Unmapped { catalog_version } => {
                format!("unmapped in lifecycle catalog v{catalog_version}")
            }
        }
    }
}

/// Combined N / N-1 release currency status and provenance returned by ISM-1407 evaluators.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrencyDecision {
    pub status: CurrencyStatus,
    pub provenance: CurrencyProvenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_license: Option<String>,
}

impl CurrencyDecision {
    /// Concise human-readable provenance string for check observations.
    pub fn provenance_summary(&self) -> String {
        match &self.matched_license {
            Some(license) => format!("{} [license: {license}]", self.provenance.summary()),
            None => self.provenance.summary(),
        }
    }
}

/// Converts a [`ReleaseCurrency`] to its ISM-1407 [`CurrencyStatus`].
pub const fn status_for_currency(currency: ReleaseCurrency) -> CurrencyStatus {
    match currency {
        ReleaseCurrency::Latest | ReleaseCurrency::Previous => CurrencyStatus::Current,
        ReleaseCurrency::Older => CurrencyStatus::Outdated,
    }
}

/// Validation or parse failure for `lifecycle-catalog.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogError(String);

impl CatalogError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Human-readable validation error message.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lifecycle catalog is invalid: {}", self.0)
    }
}

impl Error for CatalogError {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCatalogFile {
    format_version: u32,
    catalog_version: String,
    note: String,
    entries: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLifecycleEntry {
    id: String,
    service: LifecycleService,
    vendor: String,
    platform: String,
    platform_aliases: Vec<String>,
    version: String,
    version_match: VersionMatch,
    image_family: Option<String>,
    licenses: Vec<String>,
    end_of_support_date: Option<String>,
    no_published_end_date_reason: Option<String>,
    #[serde(default)]
    release_currency: Option<ReleaseCurrency>,
    #[serde(default)]
    no_release_currency_reason: Option<String>,
    #[serde(default)]
    stable_date: Option<String>,
    source_url: String,
    date_read: String,
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SLUG_LEN
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn check_clean_text(value: &str, max_chars: usize, field: &str) -> Result<(), CatalogError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return Err(CatalogError::new(format!(
            "{field} must be non-empty without leading or trailing whitespace"
        )));
    }
    if value.chars().count() > max_chars {
        return Err(CatalogError::new(format!(
            "{field} must be at most {max_chars} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(CatalogError::new(format!(
            "{field} must not contain control characters"
        )));
    }
    if value.contains('\u{2014}') {
        return Err(CatalogError::new(format!(
            "{field} must not contain em dashes"
        )));
    }
    Ok(())
}

fn parse_strict_iso_date(raw: &str, field: &str) -> Result<NaiveDate, CatalogError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err(CatalogError::new(format!(
            "{field} must be a valid YYYY-MM-DD date, got {raw:?}"
        )));
    }
    NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| {
        CatalogError::new(format!(
            "{field} must be a valid YYYY-MM-DD calendar date, got {raw:?}"
        ))
    })
}

fn parse_catalog_version_date(version: &str) -> Result<NaiveDate, CatalogError> {
    let Some((date_part, seq_part)) = version.split_once('.') else {
        return Err(CatalogError::new(format!(
            "catalogVersion must have YYYY-MM-DD.<n> format, got {version:?}"
        )));
    };
    let catalog_date = parse_strict_iso_date(date_part, "catalogVersion date")?;
    if seq_part.is_empty()
        || seq_part.starts_with('0')
        || !seq_part.bytes().all(|b| b.is_ascii_digit())
        || seq_part.parse::<u32>().ok().is_none_or(|n| n == 0)
    {
        return Err(CatalogError::new(format!(
            "catalogVersion revision must be a positive integer without leading zeros, got {version:?}"
        )));
    }
    Ok(catalog_date)
}

/// Validates a strict `https://` URL using pure standard-library parsing and returns its
/// lowercased ASCII hostname.
///
/// Rejects non-HTTPS schemes, missing or single-label hosts, raw IP literals, credentials (`@`),
/// whitespace, control characters, backslashes, and URLs longer than 2048 chars.
pub(crate) fn parse_https_host(value: &str) -> Result<String, CatalogError> {
    if value.is_empty()
        || value.chars().count() > MAX_URL_CHARS
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return Err(CatalogError::new(format!(
            "sourceUrl must be a valid https URL without whitespace, control characters, or backslashes: {value:?}"
        )));
    }
    let Some((scheme, after_scheme)) = value.split_at_checked(HTTPS_PREFIX.len()) else {
        return Err(CatalogError::new(format!(
            "sourceUrl must start with https://: {value:?}"
        )));
    };
    if !scheme.eq_ignore_ascii_case(HTTPS_PREFIX) {
        return Err(CatalogError::new(format!(
            "sourceUrl must use https:// scheme: {value:?}"
        )));
    }
    if after_scheme.is_empty() || after_scheme.starts_with(['/', '?', '#']) {
        return Err(CatalogError::new(format!(
            "sourceUrl must include a hostname immediately after https://: {value:?}"
        )));
    }
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(CatalogError::new(format!(
            "sourceUrl authority must be a hostname without credentials: {value:?}"
        )));
    }
    let host_part = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty()
                || port.contains(':')
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return Err(CatalogError::new(format!(
                    "sourceUrl has an invalid port: {value:?}"
                )));
            }
            host
        }
        None => authority,
    };
    if host_part.is_empty()
        || host_part.len() > 253
        || host_part.starts_with('.')
        || host_part.ends_with('.')
        || !host_part.contains('.')
    {
        return Err(CatalogError::new(format!(
            "sourceUrl must contain a valid domain name: {value:?}"
        )));
    }
    let labels: Vec<&str> = host_part.split('.').collect();
    if labels
        .iter()
        .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CatalogError::new(format!(
            "sourceUrl must use a domain name rather than an IP address: {value:?}"
        )));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CatalogError::new(format!(
                "sourceUrl contains an invalid hostname label: {value:?}"
            )));
        }
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(CatalogError::new(format!(
            "sourceUrl must end with an alphabetic top-level domain: {value:?}"
        )));
    }
    Ok(host_part.to_ascii_lowercase())
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

pub(crate) fn allowed_domains_for_vendor(vendor: &str) -> Option<&'static [&'static str]> {
    VENDOR_DOMAINS
        .iter()
        .find(|&&(slug, _)| slug == vendor)
        .map(|&(_, domains)| domains)
}

fn check_vendor_source_url(vendor: &str, url: &str, entry_id: &str) -> Result<(), CatalogError> {
    let host =
        parse_https_host(url).map_err(|err| CatalogError::new(format!("{entry_id}: {}", err.0)))?;
    let Some(domains) = allowed_domains_for_vendor(vendor) else {
        return Err(CatalogError::new(format!(
            "{entry_id}: vendor {vendor:?} is not in VENDOR_DOMAINS"
        )));
    };
    if domains
        .iter()
        .any(|domain| host_matches_domain(&host, domain))
    {
        Ok(())
    } else {
        Err(CatalogError::new(format!(
            "{entry_id}: sourceUrl host {host:?} is outside vendor {vendor:?}'s own site(s) {domains:?}"
        )))
    }
}

/// Normalizes a platform name, runtime identifier, or version token by collapsing internal
/// whitespace to single ASCII spaces and folding ASCII letters to lowercase.
pub fn normalize_identifier(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn normalize_license_token(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return None;
    }
    let tail = if let Some((_, after)) = lowered.rsplit_once("/licenses/") {
        after.split(['/', '?', '#']).next().unwrap_or(after)
    } else {
        lowered.as_str()
    };
    let normalized = tail.trim();
    (!normalized.is_empty()).then_some(normalized.to_owned())
}

fn normalize_override_key(raw: &str) -> String {
    raw.split(':')
        .map(normalize_identifier)
        .collect::<Vec<_>>()
        .join(":")
}

/// Parses and validates a lifecycle catalog JSON string.
pub fn parse(raw: &str) -> Result<LifecycleCatalog, CatalogError> {
    let file: RawCatalogFile =
        serde_json::from_str(raw).map_err(|err| CatalogError::new(err.to_string()))?;
    if file.format_version != FORMAT_VERSION {
        return Err(CatalogError::new(format!(
            "formatVersion must be {FORMAT_VERSION}, got {}",
            file.format_version
        )));
    }
    let catalog_date = parse_catalog_version_date(&file.catalog_version)?;
    check_clean_text(&file.note, MAX_TEXT_CHARS, "catalog note")?;
    if file.entries.is_empty() {
        return Err(CatalogError::new("catalog must contain at least one entry"));
    }

    type LookupKey = (LifecycleService, String, String, Option<String>);

    let mut entries = Vec::with_capacity(file.entries.len());
    let mut seen_ids = HashSet::with_capacity(file.entries.len());
    let mut seen_keys: HashMap<LookupKey, String> = HashMap::new();

    for (index, raw_value) in file.entries.into_iter().enumerate() {
        let label = raw_value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| format!("entry {}", index + 1), str::to_owned);
        let raw_entry: RawLifecycleEntry = serde_json::from_value(raw_value)
            .map_err(|err| CatalogError::new(format!("{label}: {err}")))?;
        let id = &raw_entry.id;

        if !valid_slug(id) {
            return Err(CatalogError::new(format!(
                "{id}: id must be kebab-case ASCII lowercase alphanumeric"
            )));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(CatalogError::new(format!("{id}: duplicate entry id")));
        }

        check_clean_text(&raw_entry.platform, MAX_SLUG_LEN, &format!("{id} platform"))?;
        check_clean_text(&raw_entry.version, MAX_SLUG_LEN, &format!("{id} version"))?;
        if let Some(ref family) = raw_entry.image_family {
            check_clean_text(family, MAX_SLUG_LEN, &format!("{id} imageFamily"))?;
        }
        if raw_entry.service == LifecycleService::GoogleCloudRuntime
            && !matches!(
                raw_entry.platform.as_str(),
                "cloud-functions" | "app-engine" | "gke"
            )
        {
            return Err(CatalogError::new(format!(
                "{id}: google-cloud-runtime platform must be cloud-functions, app-engine, or gke"
            )));
        }
        if raw_entry.service == LifecycleService::GoogleCloudRuntime
            && raw_entry.platform == "gke"
            && !raw_entry.version.starts_with("gke:")
        {
            return Err(CatalogError::new(format!(
                "{id}: google-cloud-runtime gke version must start with \"gke:\""
            )));
        }
        if raw_entry.service == LifecycleService::AzureRuntime
            && !matches!(raw_entry.platform.as_str(), "app-service" | "aks")
        {
            return Err(CatalogError::new(format!(
                "{id}: azure-runtime platform must be app-service or aks"
            )));
        }
        if raw_entry.service == LifecycleService::AzureRuntime
            && raw_entry.platform == "aks"
            && !raw_entry.version.starts_with("aks:")
        {
            return Err(CatalogError::new(format!(
                "{id}: azure-runtime aks version must start with \"aks:\""
            )));
        }
        if raw_entry.service == LifecycleService::EntraDevice
            && !matches!(
                raw_entry.platform.as_str(),
                "windows" | "windows-server" | "macos" | "ios" | "ipados" | "android"
            )
        {
            return Err(CatalogError::new(format!(
                "{id}: entra-device platform must be windows, windows-server, macos, ios, ipados, or android"
            )));
        }
        if raw_entry.service == LifecycleService::GoogleWorkspaceDevice
            && !matches!(
                raw_entry.platform.as_str(),
                "chromeos" | "android" | "ios" | "ipados"
            )
        {
            return Err(CatalogError::new(format!(
                "{id}: google-workspace-device platform must be chromeos, android, ios, or ipados"
            )));
        }
        if raw_entry.service == LifecycleService::GoogleWorkspaceChrome {
            if raw_entry.platform != "chrome" {
                return Err(CatalogError::new(format!(
                    "{id}: google-workspace-chrome platform must be chrome"
                )));
            }
            if raw_entry.version.is_empty()
                || !raw_entry.version.bytes().all(|b| b.is_ascii_digit())
                || raw_entry.version.parse::<u32>().ok().is_none_or(|n| n == 0)
            {
                return Err(CatalogError::new(format!(
                    "{id}: google-workspace-chrome version must be a positive major version number"
                )));
            }
        }

        let mut alias_set = HashSet::new();
        let norm_platform = normalize_identifier(&raw_entry.platform);
        alias_set.insert(norm_platform);
        for alias in &raw_entry.platform_aliases {
            check_clean_text(alias, MAX_SLUG_LEN, &format!("{id} platformAliases"))?;
            let norm_alias = normalize_identifier(alias);
            if !alias_set.insert(norm_alias) {
                return Err(CatalogError::new(format!(
                    "{id}: duplicate platform or alias {alias:?}"
                )));
            }
        }

        let mut norm_licenses = BTreeSet::new();
        for license in &raw_entry.licenses {
            if !valid_slug(license) {
                return Err(CatalogError::new(format!(
                    "{id}: license {license:?} must be a lowercase kebab-case token"
                )));
            }
            if !norm_licenses.insert(license.clone()) {
                return Err(CatalogError::new(format!(
                    "{id}: duplicate license {license:?}"
                )));
            }
        }

        let end_of_support_date = raw_entry
            .end_of_support_date
            .as_deref()
            .map(|date_str| parse_strict_iso_date(date_str, &format!("{id} endOfSupportDate")))
            .transpose()?;
        let no_published_end_date_reason = raw_entry
            .no_published_end_date_reason
            .map(|reason| {
                check_clean_text(
                    &reason,
                    MAX_TEXT_CHARS,
                    &format!("{id} noPublishedEndDateReason"),
                )?;
                Ok(reason)
            })
            .transpose()?;
        if end_of_support_date.is_some() == no_published_end_date_reason.is_some() {
            return Err(CatalogError::new(format!(
                "{id}: exactly one of endOfSupportDate or noPublishedEndDateReason must be set"
            )));
        }

        let no_release_currency_reason = raw_entry
            .no_release_currency_reason
            .map(|reason| {
                check_clean_text(
                    &reason,
                    MAX_TEXT_CHARS,
                    &format!("{id} noReleaseCurrencyReason"),
                )?;
                Ok(reason)
            })
            .transpose()?;
        let stable_date = raw_entry
            .stable_date
            .as_deref()
            .map(|date_str| parse_strict_iso_date(date_str, &format!("{id} stableDate")))
            .transpose()?;
        if stable_date.is_some()
            && (raw_entry.service != LifecycleService::GoogleWorkspaceDevice
                || raw_entry.platform != CHROMEOS_PLATFORM)
        {
            return Err(CatalogError::new(format!(
                "{id}: stableDate is only for google-workspace-device chromeos entries"
            )));
        }
        if raw_entry.service.is_os_service() {
            let currency_fields = [
                raw_entry.release_currency.is_some(),
                no_release_currency_reason.is_some(),
                stable_date.is_some(),
            ];
            if currency_fields.into_iter().filter(|set| *set).count() != 1 {
                return Err(CatalogError::new(format!(
                    "{id}: OS service entry must set exactly one of releaseCurrency, noReleaseCurrencyReason, or stableDate"
                )));
            }
        } else if raw_entry.release_currency.is_some() || no_release_currency_reason.is_some() {
            return Err(CatalogError::new(format!(
                "{id}: non-OS service entry must not set releaseCurrency or noReleaseCurrencyReason"
            )));
        }

        let date_read = parse_strict_iso_date(&raw_entry.date_read, &format!("{id} dateRead"))?;
        if date_read > catalog_date {
            return Err(CatalogError::new(format!(
                "{id}: dateRead ({date_read}) cannot be later than catalogVersion date ({catalog_date})"
            )));
        }

        check_vendor_source_url(&raw_entry.vendor, &raw_entry.source_url, id)?;

        let norm_version = normalize_identifier(&raw_entry.version);
        let license_keys: Vec<Option<String>> = if norm_licenses.is_empty() {
            vec![None]
        } else {
            norm_licenses.into_iter().map(Some).collect()
        };
        for name in alias_set {
            for license_key in &license_keys {
                let key = (
                    raw_entry.service,
                    name.clone(),
                    norm_version.clone(),
                    license_key.clone(),
                );
                if let Some(other_id) = seen_keys.insert(key, raw_entry.id.clone()) {
                    return Err(CatalogError::new(format!(
                        "{id}: ambiguous duplicate key ({:?}, {name:?}, {norm_version:?}, {license_key:?}) already defined by {other_id}",
                        raw_entry.service
                    )));
                }
            }
        }

        entries.push(LifecycleEntry {
            id: raw_entry.id,
            service: raw_entry.service,
            vendor: raw_entry.vendor,
            platform: raw_entry.platform,
            platform_aliases: raw_entry.platform_aliases,
            version: raw_entry.version,
            version_match: raw_entry.version_match,
            image_family: raw_entry.image_family,
            licenses: raw_entry.licenses,
            end_of_support_date,
            no_published_end_date_reason,
            release_currency: raw_entry.release_currency,
            no_release_currency_reason,
            stable_date,
            source_url: raw_entry.source_url,
            date_read,
        });
    }

    Ok(LifecycleCatalog {
        format_version: file.format_version,
        catalog_version: file.catalog_version,
        note: file.note,
        entries,
    })
}

fn loaded() -> &'static Result<LifecycleCatalog, CatalogError> {
    static CATALOG: OnceLock<Result<LifecycleCatalog, CatalogError>> = OnceLock::new();
    CATALOG.get_or_init(|| parse(SHIPPED))
}

/// Validates the shipped lifecycle catalog before server startup.
pub fn require_valid() -> Result<(), CatalogError> {
    loaded().as_ref().map(|_| ()).map_err(Clone::clone)
}

/// Returns the parsed shipped lifecycle catalog.
///
/// Startup validation (`require_valid`) and unit tests guarantee the compiled-in catalog is valid.
pub fn shipped() -> &'static LifecycleCatalog {
    loaded()
        .as_ref()
        .expect("shipped lifecycle catalog must pass require_valid")
}

/// The shipped `platform` version of `service` whose published support ends last, so that a test
/// with today's clock does not name a version that expires.
///
/// # Panics
///
/// When the catalog has no entry with an end date for the platform.
#[cfg(any(test, feature = "test-support"))]
pub fn longest_supported_version(service: LifecycleService, platform: &str) -> &'static str {
    shipped()
        .entries
        .iter()
        .filter(|entry| entry.service == service && entry.platform == platform)
        .filter(|entry| entry.end_of_support_date.is_some())
        .max_by_key(|entry| entry.end_of_support_date)
        .map(|entry| entry.version.as_str())
        .expect("the shipped catalog dates at least one version of the platform")
}

/// Compares `run_date` against `end_of_support_date`: inclusive on the end-of-support day
/// (`run_date <= end_of_support_date` is supported; `run_date > end_of_support_date` is
/// unsupported).
pub fn status_for_date(end_of_support_date: NaiveDate, run_date: NaiveDate) -> SupportStatus {
    if run_date > end_of_support_date {
        SupportStatus::Unsupported
    } else {
        SupportStatus::Supported
    }
}

fn version_matches(observed: &str, entry_version: &str, mode: VersionMatch) -> bool {
    if observed == entry_version {
        return true;
    }
    if mode == VersionMatch::Prefix {
        return observed.len() > entry_version.len()
            && observed.starts_with(entry_version)
            && matches!(observed.as_bytes()[entry_version.len()], b'.' | b'-');
    }
    false
}

fn entry_matches_platform(entry: &LifecycleEntry, normalized_platform: &str) -> bool {
    normalize_identifier(&entry.platform) == normalized_platform
        || entry
            .platform_aliases
            .iter()
            .any(|alias| normalize_identifier(alias) == normalized_platform)
}

fn find_exact_override_value<T: Copy>(
    overrides: &BTreeMap<String, T>,
    canonical_key: &str,
) -> Option<(String, T)> {
    if let Some(&value) = overrides.get(canonical_key) {
        return Some((canonical_key.to_owned(), value));
    }
    overrides.iter().find_map(|(raw_key, &value)| {
        let normalized = normalize_override_key(raw_key);
        (normalized == canonical_key).then_some((normalized, value))
    })
}

fn find_platform_override_value<T: Copy>(
    overrides: &BTreeMap<String, T>,
    normalized_platform: &str,
    normalized_version: &str,
) -> Option<(String, T)> {
    let exact_key = format!("{normalized_platform}:{normalized_version}");
    if let Some(found) = find_exact_override_value(overrides, &exact_key) {
        return Some(found);
    }
    let mut best: Option<(usize, String, T)> = None;
    for (raw_key, &value) in overrides {
        let normalized = normalize_override_key(raw_key);
        let Some((plat, prefix)) = normalized.split_once(':') else {
            continue;
        };
        if plat == normalized_platform
            && !prefix.is_empty()
            && version_matches(normalized_version, prefix, VersionMatch::Prefix)
            && best.as_ref().is_none_or(|(len, _, _)| prefix.len() > *len)
        {
            best = Some((prefix.len(), normalized, value));
        }
    }
    best.map(|(_, key, value)| (key, value))
}

fn find_exact_override(
    overrides: &BTreeMap<String, NaiveDate>,
    canonical_key: &str,
) -> Option<(String, NaiveDate)> {
    find_exact_override_value(overrides, canonical_key)
}

fn find_platform_override(
    overrides: &BTreeMap<String, NaiveDate>,
    normalized_platform: &str,
    normalized_version: &str,
) -> Option<(String, NaiveDate)> {
    find_platform_override_value(overrides, normalized_platform, normalized_version)
}

fn extract_major_minor(version_part: &str, prefix: &str) -> Option<String> {
    let base = version_part.split('-').next().unwrap_or(version_part);
    let mut parts = base.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && !minor.is_empty()
        && minor.bytes().all(|b| b.is_ascii_digit())
    {
        Some(format!("{prefix}:{major}.{minor}"))
    } else {
        None
    }
}

fn extract_gke_minor(version_part: &str) -> Option<String> {
    extract_major_minor(version_part, "gke")
}

fn extract_aks_minor(version_part: &str) -> Option<String> {
    extract_major_minor(version_part, "aks")
}

fn normalize_sles_sp_version(raw: &str) -> String {
    let norm = normalize_identifier(raw);
    for sep in ["-sp-", " sp ", "-sp", " sp", "_sp"] {
        if let Some((before, sp)) = norm.split_once(sep) {
            let major = before
                .rsplit(|ch: char| !ch.is_ascii_alphanumeric())
                .find(|part| !part.is_empty())
                .unwrap_or("");
            let sp_digits: String = sp.trim().chars().take_while(char::is_ascii_digit).collect();
            if !major.is_empty()
                && major.bytes().all(|b| b.is_ascii_digit())
                && !sp_digits.is_empty()
            {
                return format!("{major}.{sp_digits}");
            }
        }
    }
    norm
}

fn extract_ubuntu_codename_version(text: &str) -> Option<&'static str> {
    [
        ("resolute", "26.04"),
        ("noble", "24.04"),
        ("jammy", "22.04"),
        ("focal", "20.04"),
        ("bionic", "18.04"),
        ("xenial", "16.04"),
    ]
    .into_iter()
    .find_map(|(codename, ver)| text.contains(codename).then_some(ver))
}

/// Extracts a canonical Ubuntu Pro license token from Azure Marketplace `offer`/`sku` strings.
/// Callers must already have confirmed the VM is Ubuntu.
fn extract_azure_ubuntu_pro_license(offer: &str, sku: &str) -> Option<String> {
    let is_pro = offer.contains("ubuntu-pro")
        || offer.contains("ubuntu_pro")
        || sku == "ubuntu-pro"
        || sku.starts_with("ubuntu-pro-")
        || sku.starts_with("pro-")
        || sku.contains("-pro-")
        || sku.ends_with("-pro");
    if !is_pro {
        return None;
    }
    let combined = format!("{offer} {sku}");
    let compact = first_dotted_version(sku)
        .or_else(|| first_dotted_version(offer))
        .or_else(|| extract_ubuntu_codename_version(&combined).map(str::to_owned))?
        .replace('.', "");
    matches!(
        compact.as_str(),
        "1604" | "1804" | "2004" | "2204" | "2404" | "2604"
    )
    .then(|| format!("ubuntu-pro-{compact}-lts"))
}

fn ubuntu_pro_license_version(license: &str) -> Option<&'static str> {
    match license {
        "ubuntu-pro-1604-lts" => Some("16.04"),
        "ubuntu-pro-1804-lts" => Some("18.04"),
        "ubuntu-pro-2004-lts" => Some("20.04"),
        "ubuntu-pro-2204-lts" => Some("22.04"),
        "ubuntu-pro-2404-lts" => Some("24.04"),
        "ubuntu-pro-2604-lts" => Some("26.04"),
        _ => None,
    }
}

/// Returns true when `key` is a recognized versioned Azure VM license token (such as
/// `ubuntu-pro-2204-lts`), used to allow colon-free versioned license overrides while rejecting
/// bare OS names such as `ubuntu` or bare SKU suffixes such as `gen2`.
pub fn is_recognized_azure_vm_license(key: &str) -> bool {
    let norm = normalize_identifier(key);
    ubuntu_pro_license_version(&norm).is_some()
}

fn gcp_license_release_constraints(
    license: &str,
) -> Option<(&'static [&'static str], Vec<String>)> {
    if let Some(ver) = ubuntu_pro_license_version(license) {
        return Some((&["ubuntu"], vec![ver.to_owned()]));
    }
    if license.starts_with("ubuntu-") {
        for part in license.split('-') {
            if part.len() == 4
                && part.bytes().all(|b| b.is_ascii_digit())
                && matches!(&part[2..4], "04" | "10")
            {
                return Some((
                    &["ubuntu"],
                    vec![format!("{}.{}", &part[0..2], &part[2..4])],
                ));
            }
        }
    }
    if let Some(rest) = license.strip_prefix("debian-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["debian"], vec![major.to_owned()]));
    }
    if let Some(rest) = license.strip_prefix("rhel-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["rhel", "redhat"], vec![major.to_owned()]));
    }
    if license.starts_with("sles-") {
        let norm = normalize_sles_sp_version(license);
        if let Some(ver) = first_dotted_version(&norm)
            .or_else(|| first_hyphenated_version(&norm, &["16", "15", "12"]))
            .or_else(|| first_major_number(&norm, &["16", "15", "12"]))
        {
            return Some((&["sles", "sles_sap"], vec![ver]));
        }
    }
    if license.starts_with("opensuse-leap-")
        && let Some(ver) = first_dotted_version(license)
            .or_else(|| first_hyphenated_version(license, &["16", "15"]))
            .or_else(|| first_major_number(license, &["16", "15"]))
    {
        return Some((&["opensuse-leap", "opensuse"], vec![ver]));
    }
    if let Some(rest) = license.strip_prefix("rocky-linux-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["rocky", "rocky-linux"], vec![major.to_owned()]));
    }
    if let Some(rest) = license.strip_prefix("almalinux-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["almalinux"], vec![major.to_owned()]));
    }
    if let Some(rest) = license.strip_prefix("centos-stream-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["centos", "centos-stream"], vec![major.to_owned()]));
    }
    if let Some(rest) = license.strip_prefix("centos-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["centos"], vec![major.to_owned()]));
    }
    if let Some(rest) = license.strip_prefix("oracle-linux-")
        && let Some(major) = rest.split('-').next()
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["ol", "oracle", "oracle-linux"], vec![major.to_owned()]));
    }
    if let Some(rest) = license.strip_prefix("cos-")
        && let Some(milestone) = rest.split('-').next()
        && !milestone.is_empty()
        && milestone.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((&["cos"], vec![milestone.to_owned()]));
    }
    if license.starts_with("windows-server-")
        && let Some(year) = extract_windows_server_year(license)
    {
        let versions = match year {
            "2025" => vec!["2025".to_owned(), "10.0.26100".to_owned()],
            "2022" => vec!["2022".to_owned(), "10.0.20348".to_owned()],
            "2019" => vec!["2019".to_owned(), "10.0.17763".to_owned()],
            "2016" => vec!["2016".to_owned(), "10.0.14393".to_owned()],
            "2012 r2" => vec!["2012-r2".to_owned(), "2012 r2".to_owned(), "6.3".to_owned()],
            "2012" => vec!["2012".to_owned(), "6.2".to_owned()],
            _ => vec![year.to_owned()],
        };
        return Some((&["windows"], versions));
    }
    None
}

/// Returns true when a GCP Compute Engine boot-disk license token applies to the running guest OS
/// (`osInfo.shortName`, `osInfo.version`).
///
/// Versioned boot-disk licenses (such as `ubuntu-pro-2004-lts`, `rhel-8-byos`, `sles-15-sp6`,
/// `oracle-linux-8`, `opensuse-leap-15`, `windows-server-2022-dc`) apply only when both
/// `short_name` (including catalog `platformAliases`) and `version` match the license's release,
/// preventing an immutable boot-disk license override from applying after an in-place OS upgrade
/// or onto an unrelated/unmapped OS. Unversioned platform licenses (`cos`, `opensuse-leap`,
/// `fedora-coreos-*`) still verify their OS platform, and unrecognised licenses never match.
pub fn gcp_vm_license_matches_os(license: &str, short_name: &str, version: &str) -> bool {
    let Some(lic) = normalize_license_token(license) else {
        return false;
    };
    let short = normalize_identifier(short_name);
    let ver = normalize_identifier(version);
    if short.is_empty() || ver.is_empty() {
        return false;
    }
    if let Some((platforms, expected_versions)) = gcp_license_release_constraints(&lic) {
        return platforms.contains(&short.as_str())
            && expected_versions
                .iter()
                .any(|expected| version_matches(&ver, expected, VersionMatch::Prefix));
    }
    if lic == "cos"
        || matches!(
            lic.as_str(),
            "cos-stable" | "cos-beta" | "cos-dev" | "cos-lts" | "cos-arm64"
        )
    {
        return short == "cos";
    }
    if lic == "opensuse-leap" {
        return matches!(short.as_str(), "opensuse-leap" | "opensuse");
    }
    if lic == "fedora-coreos" || lic.starts_with("fedora-coreos-") {
        return matches!(short.as_str(), "fedora" | "fedora-coreos");
    }
    false
}

fn strip_windows_nt_prefix(version: &str) -> Option<&str> {
    let stripped = version
        .strip_prefix("microsoft windows nt ")
        .or_else(|| version.strip_prefix("windows nt "))?
        .trim();
    stripped
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_digit)
        .then_some(stripped)
}

fn leading_version_token(version: &str) -> Option<&str> {
    let token = version
        .split(|ch: char| ch.is_ascii_whitespace() || ch == '(')
        .next()
        .unwrap_or("")
        .trim();
    (token != version && token.as_bytes().first().is_some_and(u8::is_ascii_digit)).then_some(token)
}

fn extract_numeric_major_minor(raw: &str) -> Option<String> {
    let base = raw.split('-').next().unwrap_or(raw);
    let mut parts = base.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && !minor.is_empty()
        && minor.bytes().all(|b| b.is_ascii_digit())
    {
        Some(format!("{major}.{minor}"))
    } else {
        None
    }
}

fn first_dotted_version(text: &str) -> Option<String> {
    for raw_token in text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '.' || ch == '_'))
    {
        let token = raw_token.replace('_', ".");
        let trimmed = token.trim_matches('.');
        let mut parts = trimmed.split('.');
        let (Some(first), Some(second)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !first.is_empty()
            && first.bytes().all(|b| b.is_ascii_digit())
            && !second.is_empty()
            && second.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(format!("{first}.{second}"));
        }
    }
    None
}

fn first_hyphenated_version(text: &str, allowed_majors: &[&str]) -> Option<String> {
    for word in text.split_whitespace() {
        let parts: Vec<&str> = word.split('-').collect();
        for pair in parts.windows(2) {
            let (major, minor) = (pair[0], pair[1]);
            if allowed_majors.contains(&major)
                && !minor.is_empty()
                && minor.len() <= 2
                && minor.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(format!("{major}.{minor}"));
            }
        }
    }
    None
}

fn first_major_number(text: &str, allowed: &[&str]) -> Option<String> {
    for token in text.split(|ch: char| !ch.is_ascii_alphanumeric()) {
        if let Some(found) = allowed.iter().find(|&&v| token == v) {
            return Some((*found).to_owned());
        }
        // Handle tokens like "9lvm" (Azure RHEL Marketplace SKUs) and "ol9" / "ol94" (Oracle Linux SKUs).
        if let Some(before_lvm) = token.strip_suffix("lvm")
            && let Some(found) = allowed.iter().find(|&&v| before_lvm == v)
        {
            return Some((*found).to_owned());
        }
        if let Some(after_ol) = token.strip_prefix("ol")
            && !after_ol.is_empty()
            && after_ol.bytes().all(|b| b.is_ascii_digit())
        {
            for &cand in allowed {
                if after_ol.starts_with(cand) {
                    return Some(cand.to_owned());
                }
            }
        }
    }
    None
}

fn extract_windows_server_year(text: &str) -> Option<&'static str> {
    if text.contains("2025") {
        Some("2025")
    } else if text.contains("2022") {
        Some("2022")
    } else if text.contains("2019") {
        Some("2019")
    } else if text.contains("2016") {
        Some("2016")
    } else if text.contains("2012 r2")
        || text.contains("2012-r2")
        || text.contains("2012_r2")
        || text.contains("2012r2")
    {
        Some("2012 r2")
    } else if text.contains("2012") {
        Some("2012")
    } else {
        None
    }
}

fn extract_windows_client_feature(text: &str) -> Option<&'static str> {
    [
        "26h2", "26h1", "25h2", "24h2", "23h2", "22h2", "21h2", "21h1", "20h2",
    ]
    .into_iter()
    .find(|&ver| text.contains(ver))
}

fn extract_windows_10_feature(text: &str) -> Option<&'static str> {
    if let Some(feat) = extract_windows_client_feature(text) {
        return Some(feat);
    }
    const NUMERIC_WIN10_FEATURES: &[&str] = &[
        "2004", "1909", "1903", "1809", "1803", "1709", "1703", "1607", "1511", "1507",
    ];
    for token in text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '.')) {
        if let Some(found) = NUMERIC_WIN10_FEATURES.iter().find(|&&ver| token == ver) {
            return Some(*found);
        }
    }
    None
}

fn has_alnum_token(text: &str, targets: &[&str]) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|tok| !tok.is_empty() && targets.contains(&tok))
}

fn is_windows_ltsc_or_ltsb(text: &str) -> bool {
    has_alnum_token(text, &["ltsc", "ltsb"])
}

fn is_windows_iot(text: &str) -> bool {
    has_alnum_token(text, &["iot"])
}

fn extract_windows_11_ltsc_year(text: &str) -> Option<&'static str> {
    for token in text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '.')) {
        match token {
            "2024" | "24h2" => return Some("2024"),
            _ => {}
        }
    }
    None
}

fn extract_windows_10_ltsc_year(text: &str) -> Option<&'static str> {
    for token in text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '.')) {
        match token {
            "2021" | "21h2" => return Some("2021"),
            "2019" | "1809" => return Some("2019"),
            "2016" | "1607" => return Some("2016"),
            _ => {}
        }
    }
    None
}

/// Returns true for the official `MicrosoftWindowsDesktop:Windows-10` Marketplace SKUs that ship
/// Windows 10 Enterprise (N) 2019 LTSC (`rs5-enterprise`, `rs5-enterprise-g2`, `rs5-enterprisen`,
/// `rs5-enterprisen-g2`).
fn is_azure_win10_rs5_ltsc_2019_sku(sku: &str) -> bool {
    sku == "rs5-enterprise"
        || sku.starts_with("rs5-enterprise-")
        || sku == "rs5-enterprisen"
        || sku.starts_with("rs5-enterprisen-")
}

/// Returns true when a running Windows 11 `osName` names Enterprise (including Enterprise
/// multi-session) or Education without naming Home, Pro, Pro Education, Pro for Workstations, or
/// SE. Home/Pro editions match first, and missing or unknown editions fall back to Home/Pro.
fn windows_11_is_enterprise_or_education(text: &str) -> bool {
    let tokens: Vec<&str> = text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();
    if tokens
        .iter()
        .any(|&tok| matches!(tok, "home" | "pro" | "professional" | "se"))
    {
        return false;
    }
    tokens
        .iter()
        .any(|&tok| matches!(tok, "enterprise" | "education"))
}

/// Returns true when a deallocated Azure Marketplace Windows 11 offer/SKU names Enterprise
/// (`ent`, `entn`), Enterprise multi-session (`avd`), or Education (`edu`, `edun`) without naming
/// Home, Pro (`pro`, `pron`), or SE. Home/Pro tokens match first, and unknown editions fall back
/// to Home/Pro.
fn windows_11_sku_is_enterprise_or_education(text: &str) -> bool {
    let tokens: Vec<&str> = text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();
    if tokens
        .iter()
        .any(|&tok| matches!(tok, "home" | "pro" | "pron" | "professional" | "se"))
    {
        return false;
    }
    tokens.iter().any(|&tok| {
        matches!(
            tok,
            "enterprise" | "education" | "ent" | "entn" | "avd" | "edu" | "edun"
        )
    })
}

/// Extracted Azure VM lookup candidates: `(platform, version)` pairs plus optional license token
/// (e.g. `ubuntu-pro-2204-lts`) when an Azure Marketplace Ubuntu Pro image is identified.
pub(crate) struct AzureVmTarget {
    pub pairs: Vec<(String, String)>,
    pub raw_override_keys: Vec<String>,
    pub license: Option<String>,
}

/// Normalizes an Azure VM's `instanceView` (`osName`, `osVersion`) or deallocated fallback
/// `storageProfile.imageReference` (`offer`, `sku`) into canonical `(platform, version)` lookup
/// candidates for `LifecycleService::AzureVm`.
pub(crate) fn extract_azure_vm_target(
    os_name: &str,
    os_version: &str,
    image_offer: &str,
    image_sku: &str,
) -> AzureVmTarget {
    let name = normalize_identifier(os_name);
    let version = normalize_identifier(os_version);
    let offer = normalize_identifier(image_offer);
    let sku = normalize_identifier(image_sku);

    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut raw_override_keys: Vec<String> = Vec::new();
    let mut license: Option<String> = None;

    let mut push_pair = |plat: &str, ver: &str| {
        let p = normalize_identifier(plat);
        let v = normalize_identifier(ver);
        if !p.is_empty() && !v.is_empty() {
            let pair = (p, v);
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
    };

    if !name.is_empty() {
        if !version.is_empty() {
            raw_override_keys.push(format!("{name}:{version}"));
        }

        if name.contains("windows server") || name.contains("windowsserver") {
            if !version.is_empty() {
                push_pair("windows server", &version);
                if let Some(nt_ver) = strip_windows_nt_prefix(&version) {
                    push_pair("windows server", nt_ver);
                }
            }
            if let Some(year) =
                extract_windows_server_year(&name).or_else(|| extract_windows_server_year(&version))
            {
                push_pair("windows server", year);
            }
        } else if name.contains("windows 11") || name.contains("windows11") {
            if is_windows_ltsc_or_ltsb(&name) {
                let plat = if is_windows_iot(&name) {
                    "windows 11 iot enterprise ltsc"
                } else {
                    "windows 11 enterprise ltsc"
                };
                if !version.is_empty() {
                    push_pair(plat, &version);
                    if let Some(nt_ver) = strip_windows_nt_prefix(&version) {
                        push_pair(plat, nt_ver);
                    }
                }
                if let Some(year) = extract_windows_11_ltsc_year(&name)
                    .or_else(|| extract_windows_11_ltsc_year(&version))
                {
                    push_pair(plat, year);
                }
            } else {
                let is_ent_or_edu = windows_11_is_enterprise_or_education(&name);
                let mut push_win11 = |ver: &str| {
                    if is_ent_or_edu {
                        push_pair("windows 11 enterprise", ver);
                    }
                    push_pair("windows 11", ver);
                };
                if !version.is_empty() {
                    push_win11(&version);
                    if let Some(nt_ver) = strip_windows_nt_prefix(&version) {
                        push_win11(nt_ver);
                    }
                }
                if let Some(feat) = extract_windows_client_feature(&name)
                    .or_else(|| extract_windows_client_feature(&version))
                {
                    push_win11(feat);
                }
            }
        } else if name.contains("windows 10") || name.contains("windows10") {
            if is_windows_ltsc_or_ltsb(&name) {
                let plat = if is_windows_iot(&name) {
                    "windows 10 iot enterprise ltsc"
                } else if has_alnum_token(&name, &["ltsb"]) {
                    "windows 10 enterprise ltsb"
                } else {
                    "windows 10 enterprise ltsc"
                };
                if !version.is_empty() {
                    push_pair(plat, &version);
                    if let Some(nt_ver) = strip_windows_nt_prefix(&version) {
                        push_pair(plat, nt_ver);
                    }
                }
                if let Some(year) = extract_windows_10_ltsc_year(&name)
                    .or_else(|| extract_windows_10_ltsc_year(&version))
                {
                    push_pair(plat, year);
                }
            } else {
                if !version.is_empty() {
                    push_pair("windows 10", &version);
                    if let Some(nt_ver) = strip_windows_nt_prefix(&version) {
                        push_pair("windows 10", nt_ver);
                    }
                }
                if let Some(feat) = extract_windows_10_feature(&name)
                    .or_else(|| extract_windows_10_feature(&version))
                {
                    push_pair("windows 10", feat);
                }
            }
        } else if name.contains("ubuntu") {
            if !version.is_empty() {
                push_pair("ubuntu", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("ubuntu", tok);
                }
            } else if let Some(ver) = first_dotted_version(&name) {
                push_pair("ubuntu", &ver);
            }
            if let Some(candidate_lic) = extract_azure_ubuntu_pro_license(&offer, &sku)
                && let Some(lic_ver) = ubuntu_pro_license_version(&candidate_lic)
                && pairs.iter().any(|(plat, ver)| {
                    plat == "ubuntu" && version_matches(ver, lic_ver, VersionMatch::Prefix)
                })
            {
                license = Some(candidate_lic);
            }
        } else if name.contains("red hat") || name == "rhel" || name.starts_with("rhel ") {
            if !version.is_empty() {
                push_pair("rhel", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("rhel", tok);
                }
            } else if let Some(ver) = first_dotted_version(&name)
                .or_else(|| first_major_number(&name, &["10", "9", "8", "7"]))
            {
                push_pair("rhel", &ver);
            }
        } else if name.contains("sles") || name.contains("suse linux enterprise") {
            let norm_ver = if !version.is_empty() {
                normalize_sles_sp_version(&version)
            } else {
                normalize_sles_sp_version(&name)
            };
            if !version.is_empty() {
                push_pair("sles", &norm_ver);
                if let Some(tok) = leading_version_token(&norm_ver) {
                    push_pair("sles", tok);
                }
                push_pair("sles", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("sles", tok);
                }
            } else if let Some(ver) = first_dotted_version(&norm_ver)
                .or_else(|| first_major_number(&norm_ver, &["16", "15", "12"]))
            {
                push_pair("sles", &ver);
            }
        } else if name.contains("opensuse") {
            if !version.is_empty() {
                push_pair("opensuse-leap", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("opensuse-leap", tok);
                }
            } else if let Some(ver) = first_dotted_version(&name) {
                push_pair("opensuse-leap", &ver);
            }
        } else if name.contains("debian") {
            if !version.is_empty() {
                push_pair("debian", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("debian", tok);
                }
            } else if let Some(ver) = first_major_number(&name, &["13", "12", "11", "10"]) {
                push_pair("debian", &ver);
            }
        } else if name.contains("rocky") {
            if !version.is_empty() {
                push_pair("rocky linux", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("rocky linux", tok);
                }
            } else if let Some(ver) =
                first_dotted_version(&name).or_else(|| first_major_number(&name, &["10", "9", "8"]))
            {
                push_pair("rocky linux", &ver);
            }
        } else if name.contains("alma") {
            if !version.is_empty() {
                push_pair("almalinux", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("almalinux", tok);
                }
            } else if let Some(ver) =
                first_dotted_version(&name).or_else(|| first_major_number(&name, &["10", "9", "8"]))
            {
                push_pair("almalinux", &ver);
            }
        } else if name.contains("oracle") {
            if !version.is_empty() {
                push_pair("oracle linux", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("oracle linux", tok);
                }
            } else if let Some(ver) = first_dotted_version(&name)
                .or_else(|| first_major_number(&name, &["10", "9", "8", "7"]))
            {
                push_pair("oracle linux", &ver);
            }
        } else if name.contains("centos stream") {
            if !version.is_empty() {
                push_pair("centos stream", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("centos stream", tok);
                }
            } else if let Some(ver) = first_major_number(&name, &["10", "9", "8"]) {
                push_pair("centos stream", &ver);
            }
        } else if name.contains("centos") {
            if !version.is_empty() {
                push_pair("centos", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("centos", tok);
                }
            } else if let Some(ver) = first_major_number(&name, &["8", "7"]) {
                push_pair("centos", &ver);
            }
        } else if name.contains("azure linux") || name.contains("mariner") {
            if !version.is_empty() {
                push_pair("azure linux", &version);
                if let Some(tok) = leading_version_token(&version) {
                    push_pair("azure linux", tok);
                }
            } else if let Some(ver) = first_dotted_version(&name) {
                push_pair("azure linux", &ver);
            }
        } else if name.contains("flatcar") {
            push_pair("flatcar", "stable");
        } else if !version.is_empty() {
            push_pair(&name, &version);
        }
    } else if !offer.is_empty() || !sku.is_empty() {
        let combined = format!("{offer} {sku}").trim().to_owned();
        if !offer.is_empty() && !sku.is_empty() {
            raw_override_keys.push(format!("{offer}:{sku}"));
        }

        if offer.contains("windowsserver") || offer.contains("windows-server") {
            if let Some(year) =
                extract_windows_server_year(&sku).or_else(|| extract_windows_server_year(&offer))
            {
                push_pair("windows server", year);
            }
        } else if offer.contains("windows-11")
            || offer.contains("windows11")
            || sku.starts_with("win11-")
        {
            if is_windows_ltsc_or_ltsb(&combined) {
                let plat = if is_windows_iot(&combined) {
                    "windows 11 iot enterprise ltsc"
                } else {
                    "windows 11 enterprise ltsc"
                };
                if let Some(year) = extract_windows_11_ltsc_year(&sku)
                    .or_else(|| extract_windows_11_ltsc_year(&offer))
                {
                    push_pair(plat, year);
                }
            } else if let Some(feat) = extract_windows_client_feature(&sku)
                .or_else(|| extract_windows_client_feature(&offer))
            {
                if windows_11_sku_is_enterprise_or_education(&combined) {
                    push_pair("windows 11 enterprise", feat);
                }
                push_pair("windows 11", feat);
            }
        } else if offer.contains("windows-10")
            || offer.contains("windows10")
            || sku.starts_with("win10-")
        {
            if is_windows_ltsc_or_ltsb(&combined) || is_azure_win10_rs5_ltsc_2019_sku(&sku) {
                if is_windows_iot(&combined) {
                    if let Some(year) = extract_windows_10_ltsc_year(&sku)
                        .or_else(|| extract_windows_10_ltsc_year(&offer))
                    {
                        push_pair("windows 10 iot enterprise ltsc", year);
                    }
                } else if is_azure_win10_rs5_ltsc_2019_sku(&sku) {
                    push_pair("windows 10 enterprise ltsc", "2019");
                } else {
                    let plat = if has_alnum_token(&combined, &["ltsb"]) {
                        "windows 10 enterprise ltsb"
                    } else {
                        "windows 10 enterprise ltsc"
                    };
                    if let Some(year) = extract_windows_10_ltsc_year(&sku)
                        .or_else(|| extract_windows_10_ltsc_year(&offer))
                    {
                        push_pair(plat, year);
                    }
                }
            } else if let Some(feat) =
                extract_windows_10_feature(&sku).or_else(|| extract_windows_10_feature(&offer))
            {
                push_pair("windows 10", feat);
            }
        } else if offer.contains("ubuntu") {
            if let Some(ver) = first_dotted_version(&sku)
                .or_else(|| first_dotted_version(&offer))
                .or_else(|| extract_ubuntu_codename_version(&combined).map(str::to_owned))
            {
                push_pair("ubuntu", &ver);
            }
            license = extract_azure_ubuntu_pro_license(&offer, &sku);
        } else if offer == "rhel" || offer.starts_with("rhel-") || offer.contains("red-hat") {
            if let Some(ver) = first_dotted_version(&sku)
                .or_else(|| first_major_number(&sku, &["10", "9", "8", "7"]))
                .or_else(|| first_major_number(&offer, &["10", "9", "8", "7"]))
            {
                push_pair("rhel", &ver);
            }
        } else if offer.contains("opensuse") {
            if let Some(ver) = first_dotted_version(&combined)
                .or_else(|| first_hyphenated_version(&combined, &["16", "15"]))
            {
                push_pair("opensuse-leap", &ver);
            }
        } else if offer.contains("sles") || offer.contains("suse") {
            let norm = normalize_sles_sp_version(&combined);
            if let Some(ver) = first_dotted_version(&norm)
                .or_else(|| first_hyphenated_version(&norm, &["16", "15", "12"]))
                .or_else(|| first_major_number(&norm, &["16", "15", "12"]))
            {
                push_pair("sles", &ver);
            }
        } else if offer.contains("debian") {
            if let Some(ver) = first_major_number(&sku, &["13", "12", "11", "10"])
                .or_else(|| first_major_number(&offer, &["13", "12", "11", "10"]))
            {
                push_pair("debian", &ver);
            }
        } else if offer.contains("rocky") {
            if let Some(ver) = first_dotted_version(&sku)
                .or_else(|| first_major_number(&sku, &["10", "9", "8"]))
                .or_else(|| first_major_number(&offer, &["10", "9", "8"]))
            {
                push_pair("rocky linux", &ver);
            }
        } else if offer.contains("alma") {
            if let Some(ver) = first_dotted_version(&sku)
                .or_else(|| first_major_number(&sku, &["10", "9", "8"]))
                .or_else(|| first_major_number(&offer, &["10", "9", "8"]))
            {
                push_pair("almalinux", &ver);
            }
        } else if offer.contains("oracle") {
            if let Some(ver) = first_dotted_version(&sku)
                .or_else(|| first_major_number(&sku, &["10", "9", "8", "7"]))
                .or_else(|| first_major_number(&offer, &["10", "9", "8", "7"]))
            {
                push_pair("oracle linux", &ver);
            }
        } else if offer.contains("centos") {
            if combined.contains("stream") {
                if let Some(ver) = first_major_number(&combined, &["10", "9", "8"]) {
                    push_pair("centos stream", &ver);
                }
            } else if let Some(ver) = first_major_number(&combined, &["8", "7"]) {
                push_pair("centos", &ver);
            }
        } else if offer.contains("azure-linux") || offer.contains("mariner") {
            if let Some(ver) = first_dotted_version(&combined)
                .or_else(|| first_major_number(&combined, &["3", "2"]).map(|m| format!("{m}.0")))
            {
                push_pair("azure linux", &ver);
            }
        } else if offer.contains("flatcar") {
            push_pair("flatcar", "stable");
        }
    }

    AzureVmTarget {
        pairs,
        raw_override_keys,
        license,
    }
}

/// Normalizes an Azure App Service runtime identifier into candidate lookup keys so Linux
/// `linuxFxVersion` (`node|22-lts`, `node|22`, `dotnetcore|10.0`, `python|3.12`) and Windows
/// SiteConfig forms (`node:~22`, `node:22-lts`, `dotnet:v8.0`, `java:1.8`) match catalog entries
/// consistently.
fn azure_app_service_lookup_keys(raw_id: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push = |key: String| {
        if !key.is_empty() && !keys.contains(&key) {
            keys.push(key);
        }
    };
    push(raw_id.to_owned());
    // Strip Windows App Service leading tilde on Node versions (e.g. `node:~22` -> `node:22`),
    // and map patch-qualified Windows SiteConfig versions (`node:22.11.0`, `php:8.3.12`,
    // `python:3.12.4`, `powershell:7.4.6`) to their release-line keys as fallbacks.
    if let Some(rest) = raw_id.strip_prefix("node:~") {
        let base = rest.strip_suffix("-lts").unwrap_or(rest);
        push(format!("node:{rest}"));
        push(format!("node|{base}-lts"));
        push(format!("node|{base}"));
        if let Some(major) = base.split('.').next()
            && major != base
            && !major.is_empty()
            && major.bytes().all(|b| b.is_ascii_digit())
        {
            push(format!("node|{major}-lts"));
            push(format!("node|{major}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("node:") {
        let base = rest.strip_suffix("-lts").unwrap_or(rest);
        push(format!("node|{base}-lts"));
        push(format!("node|{base}"));
        if let Some(major) = base.split('.').next()
            && major != base
            && !major.is_empty()
            && major.bytes().all(|b| b.is_ascii_digit())
        {
            push(format!("node|{major}-lts"));
            push(format!("node|{major}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("node|") {
        let base = rest.strip_suffix("-lts").unwrap_or(rest);
        if base != rest {
            push(format!("node|{base}"));
        } else {
            push(format!("node|{base}-lts"));
        }
        if let Some(major) = base.split('.').next()
            && major != base
            && !major.is_empty()
            && major.bytes().all(|b| b.is_ascii_digit())
        {
            push(format!("node|{major}-lts"));
            push(format!("node|{major}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("dotnet|") {
        push(format!("dotnetcore|{rest}"));
    } else if let Some(rest) = raw_id.strip_prefix("dotnet-isolated|") {
        push(format!("dotnetcore|{rest}"));
        if let Some(mm) = extract_numeric_major_minor(rest) {
            push(format!("dotnetcore|{mm}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("dotnet:v") {
        // Windows `netFrameworkVersion` reports `v6.0`, `v8.0`, `v10.0` for modern .NET and
        // `v4.0` / `v4.8` / `v3.5` / `v2.0` for .NET Framework.
        push(format!("dotnet:{rest}"));
        if matches!(rest, "6.0" | "7.0" | "8.0" | "9.0" | "10.0" | "11.0") {
            push(format!("dotnetcore|{rest}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("dotnet:") {
        push(format!("dotnet:v{rest}"));
        if matches!(rest, "6.0" | "7.0" | "8.0" | "9.0" | "10.0" | "11.0") {
            push(format!("dotnetcore|{rest}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("powershell|") {
        push(format!("powershell:{rest}"));
        if let Some(mm) = extract_numeric_major_minor(rest) {
            push(format!("powershell:{mm}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("powershell:") {
        if let Some(mm) = extract_numeric_major_minor(rest) {
            push(format!("powershell:{mm}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("python:") {
        push(format!("python|{rest}"));
        if let Some(mm) = extract_numeric_major_minor(rest) {
            push(format!("python|{mm}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("php:") {
        push(format!("php|{rest}"));
        if let Some(mm) = extract_numeric_major_minor(rest) {
            push(format!("php|{mm}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("java:") {
        if rest == "1.8" || rest == "8" || rest.starts_with("1.8.") || rest.starts_with("1.8.0_") {
            push("java|8-jre8".to_owned());
            push("java:8".to_owned());
        } else {
            let major = rest.split(['.', '_', '-']).next().unwrap_or(rest);
            push(format!("java|{major}-java{major}"));
            push(format!("java:{major}"));
        }
    } else if let Some(rest) = raw_id.strip_prefix("java|") {
        if rest == "8" || rest == "1.8" || rest.starts_with("1.8.") || rest.starts_with("1.8.0_") {
            push("java|8-jre8".to_owned());
        } else if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            push(format!("java|{rest}-java{rest}"));
        }
    }
    keys
}

fn is_azure_custom_container_runtime(raw_id: &str) -> bool {
    raw_id.starts_with("docker|")
        || raw_id.starts_with("compose|")
        || raw_id.starts_with("sitecontainers")
}

impl LifecycleCatalog {
    /// Looks up a catalog entry by its unique kebab-case `id`.
    pub fn entry(&self, id: &str) -> Option<&LifecycleEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    fn decision_from_entry(
        &self,
        entry: &LifecycleEntry,
        run_date: NaiveDate,
        matched_license: Option<String>,
    ) -> LifecycleDecision {
        let status = match entry.end_of_support_date {
            Some(date) => status_for_date(date, run_date),
            None => SupportStatus::NoPublishedEndDate,
        };
        LifecycleDecision {
            status,
            provenance: DecisionProvenance::LifecycleCatalog {
                catalog_version: self.catalog_version.clone(),
                entry_id: entry.id.clone(),
                end_of_support_date: entry.end_of_support_date,
                source_url: entry.source_url.clone(),
                date_read: entry.date_read,
                no_published_end_date_reason: entry.no_published_end_date_reason.clone(),
            },
            matched_license,
        }
    }

    fn unmapped_decision(&self) -> LifecycleDecision {
        LifecycleDecision {
            status: SupportStatus::Unknown,
            provenance: DecisionProvenance::Unmapped {
                catalog_version: self.catalog_version.clone(),
            },
            matched_license: None,
        }
    }

    fn override_decision(
        key: String,
        end_of_support_date: NaiveDate,
        run_date: NaiveDate,
        matched_license: Option<String>,
    ) -> LifecycleDecision {
        LifecycleDecision {
            status: status_for_date(end_of_support_date, run_date),
            provenance: DecisionProvenance::WorkspaceOverride {
                key,
                end_of_support_date,
            },
            matched_license,
        }
    }

    fn currency_decision_from_entry(
        &self,
        entry: &LifecycleEntry,
        matched_license: Option<String>,
    ) -> CurrencyDecision {
        let status = match entry.release_currency {
            Some(currency) => status_for_currency(currency),
            None => CurrencyStatus::NoPublishedCurrencyRule,
        };
        CurrencyDecision {
            status,
            provenance: CurrencyProvenance::LifecycleCatalog {
                catalog_version: self.catalog_version.clone(),
                entry_id: entry.id.clone(),
                release_currency: entry.release_currency,
                source_url: entry.source_url.clone(),
                date_read: entry.date_read,
                no_release_currency_reason: entry.no_release_currency_reason.clone(),
            },
            matched_license,
        }
    }

    /// Release currency on `run_date` of an entry with a published `stable_date`: the newest
    /// release already on the Stable channel is the latest, the one before it the previous.
    /// `None` before the entry itself reaches the channel.
    fn currency_on(
        &self,
        entry: &LifecycleEntry,
        stable_date: NaiveDate,
        run_date: NaiveDate,
    ) -> Option<ReleaseCurrency> {
        if run_date < stable_date {
            return None;
        }
        let newer_releases = self
            .entries
            .iter()
            .filter(|other| other.service == entry.service && other.platform == entry.platform)
            .filter_map(|other| other.stable_date)
            .filter(|date| *date > stable_date && *date <= run_date)
            .count();
        Some(match newer_releases {
            0 => ReleaseCurrency::Latest,
            1 => ReleaseCurrency::Previous,
            _ => ReleaseCurrency::Older,
        })
    }

    fn unmapped_currency_decision(&self) -> CurrencyDecision {
        CurrencyDecision {
            status: CurrencyStatus::Unknown,
            provenance: CurrencyProvenance::Unmapped {
                catalog_version: self.catalog_version.clone(),
            },
            matched_license: None,
        }
    }

    fn override_currency_decision(
        key: String,
        release_currency: ReleaseCurrency,
        matched_license: Option<String>,
    ) -> CurrencyDecision {
        CurrencyDecision {
            status: status_for_currency(release_currency),
            provenance: CurrencyProvenance::WorkspaceOverride {
                key,
                release_currency,
            },
            matched_license,
        }
    }

    fn find_best_entry<F>(
        &self,
        service: LifecycleService,
        normalized_platform: &str,
        normalized_version: &str,
        filter: F,
    ) -> Option<&LifecycleEntry>
    where
        F: Fn(&LifecycleEntry) -> bool,
    {
        let mut best_prefix: Option<(usize, &LifecycleEntry)> = None;
        for entry in &self.entries {
            if entry.service != service
                || !filter(entry)
                || !entry_matches_platform(entry, normalized_platform)
            {
                continue;
            }
            let entry_ver = normalize_identifier(&entry.version);
            if entry_ver == normalized_version {
                return Some(entry);
            }
            if entry.version_match == VersionMatch::Prefix
                && version_matches(normalized_version, &entry_ver, VersionMatch::Prefix)
                && best_prefix
                    .as_ref()
                    .is_none_or(|(len, _)| entry_ver.len() > *len)
            {
                best_prefix = Some((entry_ver.len(), entry));
            }
        }
        best_prefix.map(|(_, entry)| entry)
    }

    fn find_gcp_vm_licensed(
        &self,
        short: &str,
        ver: &str,
        licenses: &[String],
    ) -> Option<&LifecycleEntry> {
        self.find_best_entry(LifecycleService::GoogleCloudVm, short, ver, |entry| {
            !entry.licenses.is_empty() && entry.licenses.iter().any(|lic| licenses.contains(lic))
        })
    }

    fn find_gcp_vm_standard(&self, short: &str, ver: &str) -> Option<&LifecycleEntry> {
        self.find_best_entry(LifecycleService::GoogleCloudVm, short, ver, |entry| {
            entry.licenses.is_empty()
        })
    }

    fn find_runtime_entry(&self, service: &str, runtime_id: &str) -> Option<&LifecycleEntry> {
        self.find_best_entry(
            LifecycleService::GoogleCloudRuntime,
            service,
            runtime_id,
            |_| true,
        )
    }

    fn find_azure_runtime_entry(&self, service: &str, runtime_id: &str) -> Option<&LifecycleEntry> {
        self.find_best_entry(LifecycleService::AzureRuntime, service, runtime_id, |_| {
            true
        })
    }

    /// Evaluates one AWS Systems Manager managed server (`PlatformName`, `PlatformVersion`)
    /// against workspace `overrides` first and the shipped `aws-ssm` catalog second (ISM-1501).
    pub fn evaluate_aws_ssm(
        &self,
        platform_name: &str,
        platform_version: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let name = normalize_identifier(platform_name);
        let version = normalize_identifier(platform_version);
        if name.is_empty() || version.is_empty() {
            return self.unmapped_decision();
        }
        if let Some((key, date)) = find_platform_override(overrides, &name, &version) {
            return Self::override_decision(key, date, run_date, None);
        }
        match self.find_best_entry(LifecycleService::AwsSsm, &name, &version, |_| true) {
            Some(entry) => self.decision_from_entry(entry, run_date, None),
            None => self.unmapped_decision(),
        }
    }

    /// Evaluates one AWS Systems Manager managed server (`PlatformName`, `PlatformVersion`) for
    /// N / N-1 release currency against workspace `overrides` first and the shipped `aws-ssm`
    /// catalog second (ISM-1407, ML3).
    pub fn evaluate_aws_ssm_currency(
        &self,
        platform_name: &str,
        platform_version: &str,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> CurrencyDecision {
        let name = normalize_identifier(platform_name);
        let version = normalize_identifier(platform_version);
        if name.is_empty() || version.is_empty() {
            return self.unmapped_currency_decision();
        }
        if let Some((key, currency)) = find_platform_override_value(overrides, &name, &version) {
            return Self::override_currency_decision(key, currency, None);
        }
        match self.find_best_entry(LifecycleService::AwsSsm, &name, &version, |_| true) {
            Some(entry) => self.currency_decision_from_entry(entry, None),
            None => self.unmapped_currency_decision(),
        }
    }

    /// Evaluates one Google Cloud Compute Engine VM (`osInfo.shortName`, `osInfo.version`, and
    /// boot-disk license URLs or tokens) against workspace `overrides` first and the shipped
    /// `google-cloud-vm` catalog second (ISM-1501).
    ///
    /// Both `osInfo.shortName` and `osInfo.version` are required: an empty or blank version never
    /// matches a dated, license-qualified entry or workspace override from the immutable boot-disk
    /// license alone. License-qualified entries (such as Ubuntu Pro) take precedence over standard
    /// `osInfo` entries only when BOTH the boot-disk license AND `osInfo` platform+version match,
    /// so an in-place OS upgrade with a stale boot-disk license cannot falsely inherit an older
    /// release's support date.
    pub fn evaluate_gcp_vm(
        &self,
        short_name: &str,
        version: &str,
        boot_disk_licenses: &[String],
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let short = normalize_identifier(short_name);
        let ver = normalize_identifier(version);
        if short.is_empty() || ver.is_empty() {
            return self.unmapped_decision();
        }
        let licenses: Vec<String> = boot_disk_licenses
            .iter()
            .filter_map(|raw| normalize_license_token(raw))
            .collect();

        for license in &licenses {
            if gcp_vm_license_matches_os(license, &short, &ver)
                && let Some((key, date)) = find_exact_override(overrides, license)
            {
                return Self::override_decision(key, date, run_date, Some(license.clone()));
            }
        }
        if let Some((key, date)) = find_platform_override(overrides, &short, &ver) {
            return Self::override_decision(key, date, run_date, None);
        }

        // Step 1: license-qualified match requiring BOTH a boot-disk license AND osInfo match.
        if !licenses.is_empty()
            && let Some(entry) = self.find_gcp_vm_licensed(&short, &ver, &licenses)
        {
            let matched = entry
                .licenses
                .iter()
                .find(|lic| licenses.contains(lic))
                .cloned();
            return self.decision_from_entry(entry, run_date, matched);
        }

        // Step 2: standard osInfo match (entries without edition-distinguishing licenses).
        if let Some(entry) = self.find_gcp_vm_standard(&short, &ver) {
            return self.decision_from_entry(entry, run_date, None);
        }

        // Step 3: fallback license match for rolling no-end-date streams only (such as Fedora
        // CoreOS reporting `shortName = "fedora"` with a stream build version). Dated
        // license-qualified entries require a matching `osInfo.version` in Step 1.
        if !licenses.is_empty() {
            for entry in &self.entries {
                if entry.service != LifecycleService::GoogleCloudVm
                    || entry.licenses.is_empty()
                    || entry.end_of_support_date.is_some()
                    || !entry_matches_platform(entry, &short)
                {
                    continue;
                }
                if let Some(matched) = entry.licenses.iter().find(|lic| licenses.contains(lic)) {
                    return self.decision_from_entry(entry, run_date, Some(matched.clone()));
                }
            }
        }

        self.unmapped_decision()
    }

    /// Evaluates one Google Cloud Compute Engine VM (`osInfo.shortName`, `osInfo.version`, and
    /// boot-disk license URLs or tokens) for N / N-1 release currency against workspace
    /// `overrides` first and the shipped `google-cloud-vm` catalog second (ISM-1407, ML3).
    pub fn evaluate_gcp_vm_currency(
        &self,
        short_name: &str,
        version: &str,
        boot_disk_licenses: &[String],
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> CurrencyDecision {
        let short = normalize_identifier(short_name);
        let ver = normalize_identifier(version);
        if short.is_empty() || ver.is_empty() {
            return self.unmapped_currency_decision();
        }
        let licenses: Vec<String> = boot_disk_licenses
            .iter()
            .filter_map(|raw| normalize_license_token(raw))
            .collect();

        for license in &licenses {
            if gcp_vm_license_matches_os(license, &short, &ver)
                && let Some((key, currency)) = find_exact_override_value(overrides, license)
            {
                return Self::override_currency_decision(key, currency, Some(license.clone()));
            }
        }
        if let Some((key, currency)) = find_platform_override_value(overrides, &short, &ver) {
            return Self::override_currency_decision(key, currency, None);
        }

        if !licenses.is_empty()
            && let Some(entry) = self.find_gcp_vm_licensed(&short, &ver, &licenses)
        {
            let matched = entry
                .licenses
                .iter()
                .find(|lic| licenses.contains(lic))
                .cloned();
            return self.currency_decision_from_entry(entry, matched);
        }

        if let Some(entry) = self.find_gcp_vm_standard(&short, &ver) {
            return self.currency_decision_from_entry(entry, None);
        }

        if !licenses.is_empty() {
            for entry in &self.entries {
                if entry.service != LifecycleService::GoogleCloudVm
                    || entry.licenses.is_empty()
                    || entry.release_currency.is_some()
                    || !entry_matches_platform(entry, &short)
                {
                    continue;
                }
                if let Some(matched) = entry.licenses.iter().find(|lic| licenses.contains(lic)) {
                    return self.currency_decision_from_entry(entry, Some(matched.clone()));
                }
            }
        }

        self.unmapped_currency_decision()
    }

    /// Evaluates one Google Cloud managed runtime (`runtime_service` in `"cloud-functions"`,
    /// `"app-engine"`, or `"gke"`, plus `runtime_id`) against workspace `overrides` first and the
    /// shipped `google-cloud-runtime` catalog second (ISM-1905).
    ///
    /// Service-qualified overrides (`<service>:<runtime>`) take precedence over unqualified
    /// overrides (`<runtime>`), and catalog lookup scopes strictly to `runtime_service` so
    /// Cloud Functions and App Engine runtimes with the same ID never collide.
    pub fn evaluate_gcp_runtime(
        &self,
        runtime_service: &str,
        runtime_id: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let service = normalize_identifier(runtime_service);
        let raw_id = normalize_identifier(runtime_id);
        if service.is_empty() || raw_id.is_empty() {
            return self.unmapped_decision();
        }

        if service == "gke" {
            let ver_part = raw_id.strip_prefix("gke:").unwrap_or(&raw_id).trim();
            if ver_part.is_empty() {
                return self.unmapped_decision();
            }
            let full_key = format!("gke:{ver_part}");
            let minor_key = extract_gke_minor(ver_part);

            if let Some((key, date)) = find_exact_override(overrides, &full_key) {
                return Self::override_decision(key, date, run_date, None);
            }
            if let Some(ref minor) = minor_key
                && let Some((key, date)) = find_exact_override(overrides, minor)
            {
                return Self::override_decision(key, date, run_date, None);
            }

            if let Some(entry) = self.find_runtime_entry("gke", &full_key) {
                return self.decision_from_entry(entry, run_date, None);
            }
            if let Some(ref minor) = minor_key
                && let Some(entry) = self.find_runtime_entry("gke", minor)
            {
                return self.decision_from_entry(entry, run_date, None);
            }
            return self.unmapped_decision();
        }

        let qualified_key = format!("{service}:{raw_id}");
        if let Some((key, date)) = find_exact_override(overrides, &qualified_key) {
            return Self::override_decision(key, date, run_date, None);
        }
        if matches!(service.as_str(), "cloud-functions" | "app-engine")
            && let Some((key, date)) = find_exact_override(overrides, &raw_id)
        {
            return Self::override_decision(key, date, run_date, None);
        }

        match self.find_runtime_entry(&service, &raw_id) {
            Some(entry) => self.decision_from_entry(entry, run_date, None),
            None => self.unmapped_decision(),
        }
    }

    fn find_azure_vm_entry(
        &self,
        target: &AzureVmTarget,
    ) -> Option<(&LifecycleEntry, Option<String>)> {
        if let Some(ref lic) = target.license {
            for (plat, ver) in &target.pairs {
                if let Some(entry) =
                    self.find_best_entry(LifecycleService::AzureVm, plat, ver, |entry| {
                        !entry.licenses.is_empty() && entry.licenses.contains(lic)
                    })
                {
                    return Some((entry, Some(lic.clone())));
                }
            }
        }
        for (plat, ver) in &target.pairs {
            if let Some(entry) =
                self.find_best_entry(LifecycleService::AzureVm, plat, ver, |entry| {
                    entry.licenses.is_empty()
                })
            {
                return Some((entry, None));
            }
        }
        None
    }

    /// Evaluates workspace `support_date_overrides` alone for one Azure virtual machine,
    /// returning `Some(decision)` when an override matches so offline replay judges apply the
    /// exact same override precedence as [`LifecycleCatalog::evaluate_azure_vm`].
    pub fn evaluate_azure_vm_override(
        os_name: &str,
        os_version: &str,
        image_offer: &str,
        image_sku: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> Option<LifecycleDecision> {
        let target = extract_azure_vm_target(os_name, os_version, image_offer, image_sku);
        Self::azure_vm_date_override(&target, run_date, overrides)
    }

    fn azure_vm_date_override(
        target: &AzureVmTarget,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> Option<LifecycleDecision> {
        if let Some(ref lic) = target.license
            && let Some((key, date)) = find_exact_override(overrides, lic)
        {
            return Some(Self::override_decision(
                key,
                date,
                run_date,
                Some(lic.clone()),
            ));
        }
        for (plat, ver) in &target.pairs {
            if let Some((key, date)) = find_platform_override(overrides, plat, ver) {
                return Some(Self::override_decision(key, date, run_date, None));
            }
        }
        for raw in &target.raw_override_keys {
            if let Some((key, date)) = find_exact_override(overrides, raw) {
                return Some(Self::override_decision(key, date, run_date, None));
            }
        }
        None
    }

    /// Evaluates one Azure virtual machine (`instanceView` `osName`/`osVersion` or deallocated
    /// `storageProfile.imageReference` `offer`/`sku`) against workspace `overrides` first and the
    /// shipped `azure-vm` catalog second (ISM-1501).
    pub fn evaluate_azure_vm(
        &self,
        os_name: &str,
        os_version: &str,
        image_offer: &str,
        image_sku: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let target = extract_azure_vm_target(os_name, os_version, image_offer, image_sku);
        if target.pairs.is_empty() && target.raw_override_keys.is_empty() {
            return self.unmapped_decision();
        }
        if let Some(decision) = Self::azure_vm_date_override(&target, run_date, overrides) {
            return decision;
        }
        match self.find_azure_vm_entry(&target) {
            Some((entry, lic)) => self.decision_from_entry(entry, run_date, lic),
            None => self.unmapped_decision(),
        }
    }

    /// Evaluates workspace `release_currency_overrides` alone for one Azure virtual machine,
    /// matching [`LifecycleCatalog::evaluate_azure_vm_currency`] override precedence.
    pub fn evaluate_azure_vm_currency_override(
        os_name: &str,
        os_version: &str,
        image_offer: &str,
        image_sku: &str,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> Option<CurrencyDecision> {
        let target = extract_azure_vm_target(os_name, os_version, image_offer, image_sku);
        Self::azure_vm_currency_override(&target, overrides)
    }

    fn azure_vm_currency_override(
        target: &AzureVmTarget,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> Option<CurrencyDecision> {
        if let Some(ref lic) = target.license
            && let Some((key, currency)) = find_exact_override_value(overrides, lic)
        {
            return Some(Self::override_currency_decision(
                key,
                currency,
                Some(lic.clone()),
            ));
        }
        for (plat, ver) in &target.pairs {
            if let Some((key, currency)) = find_platform_override_value(overrides, plat, ver) {
                return Some(Self::override_currency_decision(key, currency, None));
            }
        }
        for raw in &target.raw_override_keys {
            if let Some((key, currency)) = find_exact_override_value(overrides, raw) {
                return Some(Self::override_currency_decision(key, currency, None));
            }
        }
        None
    }

    /// Evaluates one Azure virtual machine for N / N-1 release currency against workspace
    /// `overrides` first and the shipped `azure-vm` catalog second (ISM-1407, ML3).
    pub fn evaluate_azure_vm_currency(
        &self,
        os_name: &str,
        os_version: &str,
        image_offer: &str,
        image_sku: &str,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> CurrencyDecision {
        let target = extract_azure_vm_target(os_name, os_version, image_offer, image_sku);
        if target.pairs.is_empty() && target.raw_override_keys.is_empty() {
            return self.unmapped_currency_decision();
        }
        if let Some(decision) = Self::azure_vm_currency_override(&target, overrides) {
            return decision;
        }
        match self.find_azure_vm_entry(&target) {
            Some((entry, lic)) => self.currency_decision_from_entry(entry, lic),
            None => self.unmapped_currency_decision(),
        }
    }

    /// Evaluates workspace `support_date_overrides` alone for one Azure managed online-service
    /// runtime (`"app-service"` or `"aks"`), matching [`LifecycleCatalog::evaluate_azure_runtime`].
    pub fn evaluate_azure_runtime_override(
        runtime_service: &str,
        runtime_id: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> Option<LifecycleDecision> {
        let service = normalize_identifier(runtime_service);
        let raw_id = normalize_identifier(runtime_id);
        if service.is_empty() || raw_id.is_empty() {
            return None;
        }
        if service == "aks" {
            let ver_part = raw_id.strip_prefix("aks:").unwrap_or(&raw_id).trim();
            if ver_part.is_empty() {
                return None;
            }
            let full_key = format!("aks:{ver_part}");
            let minor_key = extract_aks_minor(ver_part);
            if let Some((key, date)) = find_exact_override(overrides, &full_key) {
                return Some(Self::override_decision(key, date, run_date, None));
            }
            if let Some(ref minor) = minor_key
                && let Some((key, date)) = find_exact_override(overrides, minor)
            {
                return Some(Self::override_decision(key, date, run_date, None));
            }
            if let Some((key, date)) = find_exact_override(overrides, ver_part) {
                return Some(Self::override_decision(key, date, run_date, None));
            }
            if let Some(ref minor) = minor_key
                && let Some(bare) = minor.strip_prefix("aks:")
                && let Some((key, date)) = find_exact_override(overrides, bare)
            {
                return Some(Self::override_decision(key, date, run_date, None));
            }
            return None;
        }
        if service == "app-service" {
            let candidates = azure_app_service_lookup_keys(&raw_id);
            for cand in &candidates {
                let qualified = format!("app-service:{cand}");
                if let Some((key, date)) = find_exact_override(overrides, &qualified) {
                    return Some(Self::override_decision(key, date, run_date, None));
                }
            }
            for cand in &candidates {
                if let Some((key, date)) = find_exact_override(overrides, cand) {
                    return Some(Self::override_decision(key, date, run_date, None));
                }
            }
        }
        None
    }

    /// Evaluates one Azure managed online-service runtime (`runtime_service` in `"app-service"`
    /// or `"aks"`, plus `runtime_id`) against workspace `overrides` first and the shipped
    /// `azure-runtime` catalog second (ISM-1905).
    pub fn evaluate_azure_runtime(
        &self,
        runtime_service: &str,
        runtime_id: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let service = normalize_identifier(runtime_service);
        let raw_id = normalize_identifier(runtime_id);
        if service.is_empty() || raw_id.is_empty() {
            return self.unmapped_decision();
        }
        if let Some(decision) =
            Self::evaluate_azure_runtime_override(&service, &raw_id, run_date, overrides)
        {
            return decision;
        }

        if service == "aks" {
            let ver_part = raw_id.strip_prefix("aks:").unwrap_or(&raw_id).trim();
            if ver_part.is_empty() {
                return self.unmapped_decision();
            }
            let full_key = format!("aks:{ver_part}");
            let minor_key = extract_aks_minor(ver_part);
            if let Some(entry) = self.find_azure_runtime_entry("aks", &full_key) {
                return self.decision_from_entry(entry, run_date, None);
            }
            if let Some(ref minor) = minor_key
                && let Some(entry) = self.find_azure_runtime_entry("aks", minor)
            {
                return self.decision_from_entry(entry, run_date, None);
            }
            return self.unmapped_decision();
        }

        if service == "app-service" {
            if is_azure_custom_container_runtime(&raw_id) {
                return self.unmapped_decision();
            }
            for cand in azure_app_service_lookup_keys(&raw_id) {
                if let Some(entry) = self.find_azure_runtime_entry("app-service", &cand) {
                    return self.decision_from_entry(entry, run_date, None);
                }
            }
        }

        self.unmapped_decision()
    }

    /// Evaluates workspace `support_date_overrides` alone for one `(platform, version)` pair
    /// (used by Entra ID and Google Workspace device offline replay judges).
    pub fn evaluate_platform_override(
        platform: &str,
        version: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> Option<LifecycleDecision> {
        let plat = normalize_identifier(platform);
        let ver = normalize_identifier(version);
        if plat.is_empty() || ver.is_empty() {
            return None;
        }
        find_platform_override(overrides, &plat, &ver)
            .map(|(key, date)| Self::override_decision(key, date, run_date, None))
    }

    /// Evaluates workspace `release_currency_overrides` alone for one `(platform, version)` pair
    /// (used by Entra ID and Google Workspace device offline replay judges).
    pub fn evaluate_platform_currency_override(
        platform: &str,
        version: &str,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> Option<CurrencyDecision> {
        let plat = normalize_identifier(platform);
        let ver = normalize_identifier(version);
        if plat.is_empty() || ver.is_empty() {
            return None;
        }
        find_platform_override_value(overrides, &plat, &ver)
            .map(|(key, currency)| Self::override_currency_decision(key, currency, None))
    }

    /// Evaluates workspace `support_date_overrides` alone for one Google Workspace Chrome major
    /// version (`chrome:<major>=<YYYY-MM-DD>` or `<major>=<YYYY-MM-DD>`).
    pub fn evaluate_gws_chrome_override(
        major: u32,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> Option<LifecycleDecision> {
        if major == 0 {
            return None;
        }
        let major_str = major.to_string();
        let qualified_key = format!("chrome:{major_str}");
        if let Some((key, date)) = find_exact_override(overrides, &qualified_key) {
            return Some(Self::override_decision(key, date, run_date, None));
        }
        find_exact_override(overrides, &major_str)
            .map(|(key, date)| Self::override_decision(key, date, run_date, None))
    }

    /// Evaluates one Microsoft Entra ID directory device (`platform` and `version` in canonical
    /// form such as `windows` + `10.0.26300.10075` or `macos` + `27.2.1`) against workspace
    /// `overrides` first and the shipped `entra-device` catalog second (ISM-1501).
    pub fn evaluate_entra_device(
        &self,
        platform: &str,
        version: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let plat = normalize_identifier(platform);
        let ver = normalize_identifier(version);
        if plat.is_empty() || ver.is_empty() {
            return self.unmapped_decision();
        }
        if let Some((key, date)) = find_platform_override(overrides, &plat, &ver) {
            return Self::override_decision(key, date, run_date, None);
        }
        match self.find_best_entry(LifecycleService::EntraDevice, &plat, &ver, |_| true) {
            Some(entry) => self.decision_from_entry(entry, run_date, None),
            None => self.unmapped_decision(),
        }
    }

    /// Evaluates one Microsoft Entra ID directory device for N / N-1 release currency against
    /// workspace `overrides` first and the shipped `entra-device` catalog second (ISM-1407, ML3).
    pub fn evaluate_entra_device_currency(
        &self,
        platform: &str,
        version: &str,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> CurrencyDecision {
        let plat = normalize_identifier(platform);
        let ver = normalize_identifier(version);
        if plat.is_empty() || ver.is_empty() {
            return self.unmapped_currency_decision();
        }
        if let Some((key, currency)) = find_platform_override_value(overrides, &plat, &ver) {
            return Self::override_currency_decision(key, currency, None);
        }
        match self.find_best_entry(LifecycleService::EntraDevice, &plat, &ver, |_| true) {
            Some(entry) => self.currency_decision_from_entry(entry, None),
            None => self.unmapped_currency_decision(),
        }
    }

    /// Evaluates one Google Workspace managed device (`platform` in `chromeos`, `android`, `ios`,
    /// or `ipados`, plus version such as `158.0` or `17`) against workspace `overrides` first and
    /// the shipped `google-workspace-device` catalog second (ISM-1501).
    pub fn evaluate_gws_device(
        &self,
        platform: &str,
        version: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        let plat = normalize_identifier(platform);
        let ver = normalize_identifier(version);
        if plat.is_empty() || ver.is_empty() {
            return self.unmapped_decision();
        }
        if let Some((key, date)) = find_platform_override(overrides, &plat, &ver) {
            return Self::override_decision(key, date, run_date, None);
        }
        match self.find_best_entry(LifecycleService::GoogleWorkspaceDevice, &plat, &ver, |_| {
            true
        }) {
            Some(entry) => self.decision_from_entry(entry, run_date, None),
            None => self.unmapped_decision(),
        }
    }

    /// Evaluates one Google Workspace managed device for N / N-1 release currency against workspace
    /// `overrides` first and the shipped `google-workspace-device` catalog second (ISM-1407, ML3).
    /// A ChromeOS release is judged by the vendor's stable dates as of `run_date`.
    pub fn evaluate_gws_device_currency(
        &self,
        platform: &str,
        version: &str,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, ReleaseCurrency>,
    ) -> CurrencyDecision {
        let plat = normalize_identifier(platform);
        let ver = normalize_identifier(version);
        if plat.is_empty() || ver.is_empty() {
            return self.unmapped_currency_decision();
        }
        if let Some((key, currency)) = find_platform_override_value(overrides, &plat, &ver) {
            return Self::override_currency_decision(key, currency, None);
        }
        match self.find_best_entry(LifecycleService::GoogleWorkspaceDevice, &plat, &ver, |_| {
            true
        }) {
            Some(entry) => match entry.stable_date {
                Some(stable_date) => {
                    let release_currency = self.currency_on(entry, stable_date, run_date);
                    let judged = LifecycleEntry {
                        release_currency,
                        no_release_currency_reason: release_currency.is_none().then(|| {
                            format!(
                                "{} {} is scheduled to reach the Stable channel on {stable_date}.",
                                entry.platform, entry.version
                            )
                        }),
                        ..entry.clone()
                    };
                    self.currency_decision_from_entry(&judged, None)
                }
                None => self.currency_decision_from_entry(entry, None),
            },
            None => self.unmapped_currency_decision(),
        }
    }

    /// Evaluates one Google Workspace managed Chrome browser major version against workspace
    /// `overrides` (`chrome:<major>=<YYYY-MM-DD>` or `<major>=<YYYY-MM-DD>`) first and the
    /// shipped `google-workspace-chrome` catalog second (ISM-1704).
    pub fn evaluate_gws_chrome(
        &self,
        major: u32,
        run_date: NaiveDate,
        overrides: &BTreeMap<String, NaiveDate>,
    ) -> LifecycleDecision {
        if major == 0 {
            return self.unmapped_decision();
        }
        let major_str = major.to_string();
        let qualified_key = format!("chrome:{major_str}");
        if let Some((key, date)) = find_exact_override(overrides, &qualified_key) {
            return Self::override_decision(key, date, run_date, None);
        }
        if let Some((key, date)) = find_exact_override(overrides, &major_str) {
            return Self::override_decision(key, date, run_date, None);
        }
        match self.find_best_entry(
            LifecycleService::GoogleWorkspaceChrome,
            "chrome",
            &major_str,
            |_| true,
        ) {
            Some(entry) => self.decision_from_entry(entry, run_date, None),
            None => self.unmapped_decision(),
        }
    }
}

#[cfg(test)]
mod tests;
