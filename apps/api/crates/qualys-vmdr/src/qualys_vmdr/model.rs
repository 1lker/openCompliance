//! Observed Qualys VMDR (VM API v2) domain types, official 13-pod platform allowlist,
//! permission constants, and run inputs recorded in receipts for offline replay.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use utoipa::ToSchema;

use crate::{connector_contract::CoverageReason, vulnerability_feed::FeedSeverity};

/// Narrowest read-only Qualys user role required for `/api/2.0/fo/asset/host/` and
/// `/api/2.0/fo/asset/host/vm/detection/`. Qualys primary documentation states that Auditors have
/// no permission to view VM scanned hosts.
pub(crate) const PERM_READER_API: &str = "Reader (API access; never Auditor)";

/// Read-only permissions required for `qualys-vmdr.hosts-scanned@1`.
pub(crate) const SCANNED_PERMISSIONS: [&str; 1] = [PERM_READER_API];

/// Read-only permissions required for `qualys-vmdr.critical-high-within-sla@1`.
pub(crate) const SLA_PERMISSIONS: [&str; 1] = [PERM_READER_API];

/// Official Qualys VMDR regional platforms (13 pods).
/// Source: <https://www.qualys.com/platform-identification/>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[schema(as = QualysVmdrPlatform)]
pub enum QualysPlatform {
    #[serde(rename = "US1")]
    Us1,
    #[serde(rename = "US2")]
    Us2,
    #[serde(rename = "US3")]
    Us3,
    #[serde(rename = "US4")]
    Us4,
    #[serde(rename = "EU1")]
    Eu1,
    #[serde(rename = "EU2")]
    Eu2,
    #[serde(rename = "EU3")]
    Eu3,
    #[serde(rename = "IN1")]
    In1,
    #[serde(rename = "CA1")]
    Ca1,
    #[serde(rename = "AE1")]
    Ae1,
    #[serde(rename = "UK1")]
    Uk1,
    #[serde(rename = "AU1")]
    Au1,
    #[serde(rename = "KSA1")]
    Ksa1,
}

impl QualysPlatform {
    /// Every official Qualys VMDR regional platform pod.
    pub const ALL: [Self; 13] = [
        Self::Us1,
        Self::Us2,
        Self::Us3,
        Self::Us4,
        Self::Eu1,
        Self::Eu2,
        Self::Eu3,
        Self::In1,
        Self::Ca1,
        Self::Ae1,
        Self::Uk1,
        Self::Au1,
        Self::Ksa1,
    ];

    /// Parses an operator-supplied platform identifier (trims whitespace and normalizes ASCII
    /// case to uppercase).
    pub fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_uppercase();
        match normalized.as_str() {
            "US1" => Some(Self::Us1),
            "US2" => Some(Self::Us2),
            "US3" => Some(Self::Us3),
            "US4" => Some(Self::Us4),
            "EU1" => Some(Self::Eu1),
            "EU2" => Some(Self::Eu2),
            "EU3" => Some(Self::Eu3),
            "IN1" => Some(Self::In1),
            "CA1" => Some(Self::Ca1),
            "AE1" => Some(Self::Ae1),
            "UK1" => Some(Self::Uk1),
            "AU1" => Some(Self::Au1),
            "KSA1" => Some(Self::Ksa1),
            _ => None,
        }
    }

    /// Canonical uppercase Qualys platform pod code (for example `US1`, `EU2`, `KSA1`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us1 => "US1",
            Self::Us2 => "US2",
            Self::Us3 => "US3",
            Self::Us4 => "US4",
            Self::Eu1 => "EU1",
            Self::Eu2 => "EU2",
            Self::Eu3 => "EU3",
            Self::In1 => "IN1",
            Self::Ca1 => "CA1",
            Self::Ae1 => "AE1",
            Self::Uk1 => "UK1",
            Self::Au1 => "AU1",
            Self::Ksa1 => "KSA1",
        }
    }

    /// Official Qualys VM API hostname for this platform pod.
    pub const fn api_host(self) -> &'static str {
        match self {
            Self::Us1 => "qualysapi.qualys.com",
            Self::Us2 => "qualysapi.qg2.apps.qualys.com",
            Self::Us3 => "qualysapi.qg3.apps.qualys.com",
            Self::Us4 => "qualysapi.qg4.apps.qualys.com",
            Self::Eu1 => "qualysapi.qualys.eu",
            Self::Eu2 => "qualysapi.qg2.apps.qualys.eu",
            Self::Eu3 => "qualysapi.qg3.apps.qualys.it",
            Self::In1 => "qualysapi.qg1.apps.qualys.in",
            Self::Ca1 => "qualysapi.qg1.apps.qualys.ca",
            Self::Ae1 => "qualysapi.qg1.apps.qualys.ae",
            Self::Uk1 => "qualysapi.qg1.apps.qualys.co.uk",
            Self::Au1 => "qualysapi.qg1.apps.qualys.com.au",
            Self::Ksa1 => "qualysapi.qg1.apps.qualys.sa",
        }
    }

    /// Official Qualys VM API HTTPS origin for this platform pod.
    pub const fn api_base_url(self) -> &'static str {
        match self {
            Self::Us1 => "https://qualysapi.qualys.com",
            Self::Us2 => "https://qualysapi.qg2.apps.qualys.com",
            Self::Us3 => "https://qualysapi.qg3.apps.qualys.com",
            Self::Us4 => "https://qualysapi.qg4.apps.qualys.com",
            Self::Eu1 => "https://qualysapi.qualys.eu",
            Self::Eu2 => "https://qualysapi.qg2.apps.qualys.eu",
            Self::Eu3 => "https://qualysapi.qg3.apps.qualys.it",
            Self::In1 => "https://qualysapi.qg1.apps.qualys.in",
            Self::Ca1 => "https://qualysapi.qg1.apps.qualys.ca",
            Self::Ae1 => "https://qualysapi.qg1.apps.qualys.ae",
            Self::Uk1 => "https://qualysapi.qg1.apps.qualys.co.uk",
            Self::Au1 => "https://qualysapi.qg1.apps.qualys.com.au",
            Self::Ksa1 => "https://qualysapi.qg1.apps.qualys.sa",
        }
    }

    /// Parsed official Qualys VM API origin URL for this platform pod.
    pub fn api_origin(self) -> Url {
        Url::parse(self.api_base_url()).expect("static official Qualys VMDR platform URL is valid")
    }
}

impl fmt::Display for QualysPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validates that `url` targets one of the 13 official Qualys HTTPS platform hosts with no
/// userinfo, no explicit non-default port, root path only, and no query or fragment.
pub(crate) fn is_official_origin(url: &Url) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let Some(Host::Domain(domain)) = url.host() else {
        return false;
    };
    QualysPlatform::ALL
        .iter()
        .any(|platform| domain.eq_ignore_ascii_case(platform.api_host()))
}

/// Why reading Qualys VMDR failed or stopped early. Never contains credentials or file paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    /// The username or password file could not be read, is not a regular file, exceeds 64 KiB, or
    /// holds invalid credentials.
    SecretUnreadable,
    /// Qualys refused the credentials (HTTP 401 or authentication XML error).
    Authentication,
    /// Qualys refused access to an endpoint due to missing role/API permissions (HTTP 403 or XML
    /// code `1901` — including accounts configured with the `Auditor` role instead of `Reader`).
    PermissionDenied,
    /// Qualys rate-limited requests (HTTP 409 Conflict with `X-RateLimit-ToWait-Sec` / XML error
    /// codes `1960` or `1965`, or HTTP 429) beyond retry budget or run deadline.
    RateLimited,
    /// Pagination stopped early due to a later-page failure, repeated cursor loop, empty `1980`
    /// URL, page cap exhaustion, or run deadline expiry mid-listing.
    PaginationGap,
    /// Qualys was unreachable, returned 5xx/redirect/XML parse error/XXE payload, or timed out.
    Unavailable,
    /// Qualys returned an untrusted cross-origin or wrong-path pagination URL or unexpected error.
    InvalidResponse,
    /// Response body exceeded the deployment's connector response size limit.
    ResponseTooLarge,
}

impl SourceError {
    /// Maps a Qualys VMDR read failure to the provider-neutral connector coverage reason.
    pub const fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::Authentication => CoverageReason::CredentialRefused,
            Self::SecretUnreadable
            | Self::Unavailable
            | Self::InvalidResponse
            | Self::ResponseTooLarge => CoverageReason::SourceUnavailable,
        }
    }

    const fn severity_rank(self) -> u8 {
        match self {
            Self::SecretUnreadable => 0,
            Self::Authentication => 1,
            Self::PermissionDenied => 2,
            Self::RateLimited => 3,
            Self::PaginationGap => 4,
            Self::ResponseTooLarge => 5,
            Self::InvalidResponse => 6,
            Self::Unavailable => 7,
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SecretUnreadable => {
                "the Qualys VMDR username or password file could not be read or holds invalid credentials"
            }
            Self::Authentication => {
                "Qualys VMDR refused the credentials (HTTP 401); verify the username, password, API access, and configured platform pod"
            }
            Self::PermissionDenied => {
                "Qualys VMDR denied access (HTTP 403 / XML 1901); use a Reader account with API access enabled (never Auditor)"
            }
            Self::RateLimited => {
                "Qualys VMDR rate-limited collection requests (HTTP 409 / 429)"
            }
            Self::PaginationGap => {
                "Qualys VMDR paginated XML listing ended before all pages were read"
            }
            Self::Unavailable => {
                "the Qualys VMDR API could not be reached or returned an unreadable XML response"
            }
            Self::InvalidResponse => {
                "Qualys VMDR returned an invalid or untrusted response or pagination URL"
            }
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        })
    }
}

impl std::error::Error for SourceError {}

/// Normalized Qualys VMDR severity derived from QDS (1–100) with fallback to Qualys `SEVERITY`
/// (1–5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrSeverity)]
pub enum QualysSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl QualysSeverity {
    /// Maps Qualys QDS (`1..=100`) first, falling back to Qualys `SEVERITY` (`1..=5`).
    pub fn from_qds_or_level(qds: Option<u8>, severity_level: Option<u8>) -> Option<Self> {
        if let Some(score) = qds {
            match score {
                90..=100 => return Some(Self::Critical),
                70..=89 => return Some(Self::High),
                40..=69 => return Some(Self::Medium),
                1..=39 => return Some(Self::Low),
                _ => {}
            }
        }
        match severity_level {
            Some(5) => Some(Self::Critical),
            Some(4) => Some(Self::High),
            Some(3) => Some(Self::Medium),
            Some(1 | 2) => Some(Self::Low),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    pub const fn feed_severity(self) -> FeedSeverity {
        match self {
            Self::Critical => FeedSeverity::Critical,
            Self::High => FeedSeverity::High,
            Self::Medium => FeedSeverity::Medium,
            Self::Low => FeedSeverity::Low,
        }
    }

    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
        }
    }
}

/// Normalized Qualys VM detection type (only `Confirmed` and `Potential` are collected;
/// `Info`, `Information Gathered`, and `Practice` are skipped).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualysDetectionType {
    Confirmed,
    Potential,
}

impl QualysDetectionType {
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "confirmed" => Some(Self::Confirmed),
            "potential" => Some(Self::Potential),
            _ => None,
        }
    }
}

/// Normalized Qualys VM detection status (`New`, `Active`, `Re-Opened`/`Reopened`, `Fixed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualysDetectionStatus {
    New,
    Active,
    Reopened,
    Fixed,
}

impl QualysDetectionStatus {
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "new" => Some(Self::New),
            "active" => Some(Self::Active),
            "re-opened" | "reopened" => Some(Self::Reopened),
            "fixed" => Some(Self::Fixed),
            _ => None,
        }
    }

    pub const fn is_open(self) -> bool {
        matches!(self, Self::New | Self::Active | Self::Reopened)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Active => "active",
            Self::Reopened => "reopened",
            Self::Fixed => "fixed",
        }
    }
}

/// One Qualys VMDR host returned by `GET /api/2.0/fo/asset/host/` with its scan timestamps merged
/// across both `asset/host/` and `asset/host/vm/detection/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualysHost {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracking_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qg_hostid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_vm_scanned_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_vm_auth_scanned_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_vuln_scan_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_detection_scan_at: Option<DateTime<Utc>>,
    /// Maximum valid UTC timestamp across `LAST_VM_SCANNED_DATE`, `LAST_VM_AUTH_SCANNED_DATE`,
    /// `LAST_VULN_SCAN_DATETIME`, and `LAST_SCAN_DATETIME` from both endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_at: Option<DateTime<Utc>>,
}

impl QualysHost {
    /// Recomputes `last_scan_at` as the latest valid UTC timestamp across all recorded scan
    /// timestamp fields.
    pub fn recompute_last_scan_at(&mut self) {
        self.last_scan_at = [
            self.last_vm_scanned_at,
            self.last_vm_auth_scanned_at,
            self.last_vuln_scan_at,
            self.last_detection_scan_at,
        ]
        .into_iter()
        .flatten()
        .max();
    }

    /// Preferred display label for this host (DNS -> NetBIOS -> IP -> host ID).
    pub fn display_name(&self) -> String {
        self.dns
            .as_deref()
            .or(self.netbios.as_deref())
            .or(self.ip.as_deref())
            .unwrap_or(&self.id)
            .to_owned()
    }

    /// Returns all case-insensitive identifiers that an `in_scope_hosts` entry may match.
    pub fn normalized_identifiers(&self) -> Vec<String> {
        let mut out = Vec::new();
        for candidate in [
            Some(self.id.as_str()),
            self.ip.as_deref(),
            self.dns.as_deref(),
            self.netbios.as_deref(),
            self.qg_hostid.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let lowered = candidate.trim().to_ascii_lowercase();
            if !lowered.is_empty() && !out.contains(&lowered) {
                out.push(lowered);
            }
        }
        if let Some(dns) = self.dns.as_deref()
            && let Some((short, _)) = dns.trim().split_once('.')
        {
            let lowered = short.trim().to_ascii_lowercase();
            if !lowered.is_empty() && !out.contains(&lowered) {
                out.push(lowered);
            }
        }
        out
    }
}

/// One Confirmed or Potential Qualys VM detection returned by
/// `GET /api/2.0/fo/asset/host/vm/detection/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualysDetection {
    pub host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_vuln_id: Option<String>,
    pub qid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub detection_type: QualysDetectionType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qds: Option<u8>,
    pub severity: QualysSeverity,
    pub status: QualysDetectionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_found: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_found: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fixed: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_test: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default)]
    pub is_ignored: bool,
    #[serde(default)]
    pub is_disabled: bool,
}

/// Active Open Compliance dual-control disposition taking a finding out of
/// `qualys-vmdr.critical-high-within-sla@1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrVulnerabilityDisposition)]
pub enum VulnerabilityDisposition {
    Accepted,
    FalsePositive,
}

impl VulnerabilityDisposition {
    /// Parses a stored vulnerability register disposition status.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "accepted" => Some(Self::Accepted),
            "false_positive" => Some(Self::FalsePositive),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::FalsePositive => "false_positive",
        }
    }
}

/// One active Open Compliance dual-control disposition (`accepted` unexpired or
/// `false_positive`) captured inside the run commit transaction so receipts replay offline.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisposedVulnerability {
    pub external_key: String,
    pub disposition: VulnerabilityDisposition,
}

/// Operator-configured parameters for `qualys-vmdr.hosts-scanned@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_window_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_scope_hosts: Vec<String>,
}

/// Operator-configured parameters for `qualys-vmdr.critical-high-within-sla@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlaParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_window_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_scope_hosts: Vec<String>,
}

/// Combined operator settings recorded on a Qualys VMDR run receipt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualysVmdrParameters {
    #[serde(default)]
    pub scanned: ScannedParameters,
    #[serde(default)]
    pub sla: SlaParameters,
}

impl QualysVmdrParameters {
    /// Builds matching `ScannedParameters` and `SlaParameters` when both rules share the same
    /// scan freshness window and host override list.
    pub fn uniform(
        scan_window_days: Option<u16>,
        critical_days: Option<u16>,
        high_days: Option<u16>,
        in_scope_hosts: Vec<String>,
    ) -> Self {
        Self {
            scanned: ScannedParameters {
                scan_window_days,
                in_scope_hosts: in_scope_hosts.clone(),
            },
            sla: SlaParameters {
                critical_days,
                high_days,
                scan_window_days,
                in_scope_hosts,
            },
        }
    }
}

/// Everything one Qualys VMDR collection run observed, stored in the run receipt for deterministic
/// offline replay. Never holds credentials, secret file paths, or raw XML payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inputs {
    pub platform: QualysPlatform,
    pub observed_at: DateTime<Utc>,
    pub parameters: QualysVmdrParameters,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_dispositions: Vec<DisposedVulnerability>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detections_error: Option<SourceError>,
    #[serde(default)]
    pub hosts: Vec<QualysHost>,
    #[serde(default)]
    pub detections: Vec<QualysDetection>,
    /// The host of each open detection whose type, status or severity this code does not know.
    /// The listing answered, so this is not a source error.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_detection_hosts: Vec<String>,
}

impl Inputs {
    /// Source errors affecting `qualys-vmdr.hosts-scanned@1` (host inventory endpoint).
    pub fn scanned_errors(&self) -> Vec<SourceError> {
        self.hosts_error.into_iter().collect()
    }

    /// Source errors observed across both host inventory and VM detections endpoints.
    pub fn all_errors(&self) -> Vec<SourceError> {
        let mut errors = Vec::new();
        if let Some(error) = self.hosts_error {
            errors.push(error);
        }
        if let Some(error) = self.detections_error {
            errors.push(error);
        }
        errors
    }

    /// Whether `target` occurred on either endpoint in this run.
    pub fn has_error(&self, target: SourceError) -> bool {
        self.hosts_error == Some(target) || self.detections_error == Some(target)
    }

    /// Highest-precedence source error across all endpoints for connection health and SLA.
    pub fn primary_error(&self) -> Option<SourceError> {
        self.all_errors()
            .into_iter()
            .min_by_key(|error| error.severity_rank())
    }

    /// Highest-precedence source error affecting host scan coverage.
    pub fn primary_scanned_error(&self) -> Option<SourceError> {
        self.scanned_errors()
            .into_iter()
            .min_by_key(|error| error.severity_rank())
    }

    /// Whether the host inventory listing completed with zero errors.
    pub fn hosts_complete(&self) -> bool {
        self.hosts_error.is_none()
    }

    /// Whether both host inventory and VM detections listings completed with zero errors.
    pub fn all_listings_complete(&self) -> bool {
        self.hosts_error.is_none() && self.detections_error.is_none()
    }
}
