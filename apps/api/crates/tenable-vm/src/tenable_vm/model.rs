//! Observed Tenable Vulnerability Management REST API domain types, official deployment origins,
//! permission constants, external key derivation, and run inputs recorded in receipts for offline
//! replay.

use std::fmt;

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use utoipa::ToSchema;

use crate::{
    connector_contract::CoverageReason,
    limits::TITLE_MAX,
    vulnerability_feed::FeedSeverity,
};

/// Matches `0156_vulnerabilities.sql`: `CHECK (length(external_key) BETWEEN 1 AND 160)`.
pub const EXTERNAL_KEY_MAX: usize = TITLE_MAX;

/// Narrowest read-only Tenable VM permission required to export assets and vulnerabilities
/// (`POST /assets/v2/export` and `POST /vulns/export`; FedRAMP GovCloud requires
/// `Administrator [64]` for asset exports).
pub(crate) const PERM_ASSETS_AND_VULNS: &str = "Basic [16] + Can View on All Assets";

/// Narrowest read-only Tenable VM permission required to list configured scan history
/// (`GET /scans`).
pub(crate) const PERM_SCANS_VIEW: &str = "Basic [16] + Can View [16] on Scans";

/// Read-only permissions associated with `tenable-vm.assets-scanned@1`.
pub(crate) const SCANNED_PERMISSIONS: [&str; 2] = [PERM_ASSETS_AND_VULNS, PERM_SCANS_VIEW];

/// Read-only permissions associated with `tenable-vm.critical-high-within-sla@1`.
pub(crate) const SLA_PERMISSIONS: [&str; 1] = [PERM_ASSETS_AND_VULNS];

/// Official Tenable Vulnerability Management cloud deployments.
/// Source: <https://developer.tenable.com/docs/determine-your-tenable-cloud-region>
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmDeployment)]
pub enum Deployment {
    #[default]
    Cloud,
    Fedcloud,
}

impl Deployment {
    /// Every official Tenable Vulnerability Management deployment origin.
    pub const ALL: [Self; 2] = [Self::Cloud, Self::Fedcloud];

    /// Parses an operator-supplied deployment identifier (trims whitespace, case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cloud" => Some(Self::Cloud),
            "fedcloud" => Some(Self::Fedcloud),
            _ => None,
        }
    }

    /// Canonical deployment identifier (`"cloud"` or `"fedcloud"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cloud => "cloud",
            Self::Fedcloud => "fedcloud",
        }
    }

    /// Official Tenable Vulnerability Management HTTPS hostname for this deployment.
    pub const fn api_host(self) -> &'static str {
        match self {
            Self::Cloud => "cloud.tenable.com",
            Self::Fedcloud => "fedcloud.tenable.com",
        }
    }

    /// Official Tenable Vulnerability Management HTTPS base URL for this deployment.
    pub const fn api_base_url(self) -> &'static str {
        match self {
            Self::Cloud => "https://cloud.tenable.com",
            Self::Fedcloud => "https://fedcloud.tenable.com",
        }
    }

    /// Parsed official Tenable Vulnerability Management HTTPS origin.
    pub fn api_origin(self) -> Url {
        Url::parse(self.api_base_url()).expect("static official Tenable VM base URL is valid")
    }
}

impl fmt::Display for Deployment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validates that `url` targets one of the two official Tenable VM HTTPS origins with no
/// userinfo, no explicit non-default port, no non-root path, no query, and no fragment.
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
    Deployment::ALL
        .iter()
        .any(|deployment| domain.eq_ignore_ascii_case(deployment.api_host()))
}

/// Why reading Tenable VM failed or stopped early. Never contains API keys or secret paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    /// One of the API key files could not be read, is not a regular file, exceeds 64 KiB, or
    /// holds no usable key.
    SecretUnreadable,
    /// Tenable VM refused the `X-ApiKeys` credentials (HTTP 401).
    Authentication,
    /// Tenable VM denied access to an endpoint due to missing read permissions (HTTP 403).
    PermissionDenied,
    /// Tenable VM rate-limited requests (HTTP 429) beyond retry budget or run deadline.
    RateLimited,
    /// Export chunk listing exceeded the bounded chunk cap or failed partway through downloading
    /// chunks.
    PaginationGap,
    /// An asynchronous Tenable VM export job reported `ERROR`, `CANCELLED`, or an unknown terminal
    /// status.
    ExportFailed,
    /// Tenable VM could not be reached, returned 5xx/redirect/unexpected 4xx, or timed out before
    /// finishing.
    Unavailable,
    /// Tenable VM returned HTTP 400, malformed JSON, missing required fields, an unsafe export
    /// UUID, or an invalid timestamp.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

impl SourceError {
    /// Maps a Tenable VM read failure to the provider-neutral connector coverage reason.
    pub const fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::SecretUnreadable
            | Self::Authentication
            | Self::ExportFailed
            | Self::Unavailable
            | Self::InvalidResponse
            | Self::ResponseTooLarge => CoverageReason::SourceUnavailable,
        }
    }

    pub(crate) const fn severity_rank(self) -> u8 {
        match self {
            Self::SecretUnreadable => 0,
            Self::Authentication => 1,
            Self::PermissionDenied => 2,
            Self::RateLimited => 3,
            Self::PaginationGap => 4,
            Self::ExportFailed => 5,
            Self::ResponseTooLarge => 6,
            Self::InvalidResponse => 7,
            Self::Unavailable => 8,
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SecretUnreadable => {
                "the Tenable VM access key or secret key file could not be read or holds no usable key"
            }
            Self::Authentication => {
                "Tenable VM refused the API keys (HTTP 401); verify both access and secret keys are active and match the configured deployment"
            }
            Self::PermissionDenied => {
                "Tenable VM denied access to a required read endpoint (HTTP 403); grant Basic [16] with Can View on All Assets and Can View [16] on Scans (or Administrator [64] for FedRAMP GovCloud asset exports)"
            }
            Self::RateLimited => "Tenable VM rate-limited collection requests (HTTP 429)",
            Self::PaginationGap => {
                "Tenable VM export chunk download stopped before all chunks were read"
            }
            Self::ExportFailed => "a Tenable VM export job failed or was cancelled before finishing",
            Self::Unavailable => "the Tenable VM REST API could not be reached before the run deadline",
            Self::InvalidResponse => "Tenable VM returned an invalid or unexpected response",
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        })
    }
}

impl std::error::Error for SourceError {}

/// Tenable VM vulnerability severities tracked by Open Compliance (`info` / `0` is skipped).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmSeverity)]
pub enum TenableSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl TenableSeverity {
    /// Parses a Tenable VM severity label (`critical`, `high`, `medium`, `low`) or numeric level
    /// (`4`, `3`, `2`, `1`). Returns `None` for `info` / `0` or unrecognized values.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" | "4" => Some(Self::Critical),
            "high" | "3" => Some(Self::High),
            "medium" | "2" => Some(Self::Medium),
            "low" | "1" => Some(Self::Low),
            _ => None,
        }
    }

    /// Parses a Tenable numeric `severity_id` (`4` = critical, `3` = high, `2` = medium, `1` = low).
    pub const fn from_severity_id(id: i64) -> Option<Self> {
        match id {
            4 => Some(Self::Critical),
            3 => Some(Self::High),
            2 => Some(Self::Medium),
            1 => Some(Self::Low),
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

    /// Maps directly to the shared IAN-121 vulnerabilities register [`FeedSeverity`].
    pub const fn to_feed_severity(self) -> FeedSeverity {
        match self {
            Self::Critical => FeedSeverity::Critical,
            Self::High => FeedSeverity::High,
            Self::Medium => FeedSeverity::Medium,
            Self::Low => FeedSeverity::Low,
        }
    }
}

/// Tenable VM vulnerability lifecycle state returned by `POST /vulns/export`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmFindingState)]
pub enum TenableFindingState {
    Open,
    Reopened,
    Fixed,
}

impl TenableFindingState {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "OPEN" => Some(Self::Open),
            "REOPENED" => Some(Self::Reopened),
            "FIXED" => Some(Self::Fixed),
            _ => None,
        }
    }

    pub const fn is_open(self) -> bool {
        matches!(self, Self::Open | Self::Reopened)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Reopened => "reopened",
            Self::Fixed => "fixed",
        }
    }
}

/// One configured Tenable VM scan summary returned by `GET /scans`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenableScan {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modification_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<DateTime<Utc>>,
}

/// One asset exported from Tenable VM `POST /assets/v2/export`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenableAsset {
    pub id: String,
    pub display_name: String,
    /// Normalized lowercase identifiers (UUID, FQDNs, hostnames, IPv4s, IPv6s) for case-insensitive
    /// `in_scope_assets` matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operating_systems: Vec<String>,
    #[serde(default)]
    pub has_agent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    /// Maximum valid UTC timestamp among `last_authenticated_scan_date`, `last_licensed_scan_date`,
    /// and `last_scan_time`. `None` means the asset has never been scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_at: Option<DateTime<Utc>>,
}

/// One normalized vulnerability finding exported from Tenable VM `POST /vulns/export`.
/// Raw Tenable plugin `output` blobs are never deserialized or stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenableFinding {
    pub asset_uuid: String,
    pub asset_name: String,
    /// Normalized lowercase identifiers from the finding's embedded `asset` block (UUID, FQDN,
    /// hostname, IPv4, IPv6) so `in_scope_assets` matching still works if `/assets/v2/export` fails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_identifiers: Vec<String>,
    pub plugin_id: u64,
    pub plugin_name: String,
    /// Truncated plugin synopsis kept in memory for vulnerabilities register sync and omitted from
    /// persisted `tenable_vm_runs.receipt` JSONB.
    #[serde(default, skip_serializing)]
    pub synopsis: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    pub severity: TenableSeverity,
    pub state: TenableFindingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_found: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_found: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fixed: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// CVSS v3 base score stored in integer tenths (`0..=100`) for deterministic offline replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss3_score_tenths: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss3_vector: Option<String>,
    /// Tenable VPR score (`vpr.score` / `vpr_score`) stored in integer tenths (`0..=100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpr_score_tenths: Option<i16>,
}

/// Active Open Compliance dual-control disposition taking a finding out of
/// `tenable-vm.critical-high-within-sla@1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmVulnerabilityDisposition)]
pub enum VulnerabilityDisposition {
    Accepted,
    FalsePositive,
}

impl VulnerabilityDisposition {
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

/// One active Open Compliance dual-control disposition (`accepted` unexpired or `false_positive`)
/// captured inside the run commit transaction so receipts replay offline.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisposedVulnerability {
    pub external_key: String,
    pub disposition: VulnerabilityDisposition,
}

/// Operator-configured parameters for `tenable-vm.assets-scanned@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_window_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_scope_assets: Vec<String>,
}

/// Operator-configured parameters for `tenable-vm.critical-high-within-sla@1`.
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
    pub in_scope_assets: Vec<String>,
}

/// Combined operator settings recorded on a Tenable VM run receipt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenableVmParameters {
    #[serde(default)]
    pub scanned: ScannedParameters,
    #[serde(default)]
    pub sla: SlaParameters,
}

impl TenableVmParameters {
    /// Builds matching [`ScannedParameters`] and [`SlaParameters`] for scenarios where both rules
    /// share the same scan window and in-scope asset list.
    pub fn uniform(
        scan_window_days: Option<u16>,
        critical_days: Option<u16>,
        high_days: Option<u16>,
        in_scope_assets: Vec<String>,
    ) -> Self {
        Self {
            scanned: ScannedParameters {
                scan_window_days,
                in_scope_assets: in_scope_assets.clone(),
            },
            sla: SlaParameters {
                critical_days,
                high_days,
                scan_window_days,
                in_scope_assets,
            },
        }
    }
}

/// Everything one Tenable VM collection run observed, stored in the run receipt for deterministic
/// offline replay. Never holds API keys, secret paths, or raw plugin output blobs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inputs {
    pub deployment: Deployment,
    pub observed_at: DateTime<Utc>,
    pub parameters: TenableVmParameters,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_dispositions: Vec<DisposedVulnerability>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scans_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulns_error: Option<SourceError>,
    #[serde(default)]
    pub scans: Vec<TenableScan>,
    #[serde(default)]
    pub assets: Vec<TenableAsset>,
    #[serde(default)]
    pub findings: Vec<TenableFinding>,
}

impl Inputs {
    /// Returns every source error across `/scans`, `/assets/v2/export`, and `/vulns/export`.
    pub fn all_errors(&self) -> Vec<SourceError> {
        let mut errors = Vec::new();
        if let Some(err) = self.scans_error {
            errors.push(err);
        }
        if let Some(err) = self.assets_error {
            errors.push(err);
        }
        if let Some(err) = self.vulns_error {
            errors.push(err);
        }
        errors
    }

    /// Returns source errors affecting SLA evaluation (`/assets/v2/export` and `/vulns/export`,
    /// excluding supplemental `/scans`).
    pub fn sla_errors(&self) -> Vec<SourceError> {
        let mut errors = Vec::new();
        if let Some(err) = self.assets_error {
            errors.push(err);
        }
        if let Some(err) = self.vulns_error {
            errors.push(err);
        }
        errors
    }

    /// Whether `target` occurred on any endpoint in this run.
    pub fn has_error(&self, target: SourceError) -> bool {
        self.scans_error == Some(target)
            || self.assets_error == Some(target)
            || self.vulns_error == Some(target)
    }

    /// Highest-precedence source error across all endpoints (used for connection health).
    pub fn primary_error(&self) -> Option<SourceError> {
        self.all_errors()
            .into_iter()
            .min_by_key(|error| error.severity_rank())
    }

    /// Highest-precedence source error across asset and vulnerability exports (used for SLA).
    pub fn primary_sla_error(&self) -> Option<SourceError> {
        self.sla_errors()
            .into_iter()
            .min_by_key(|error| error.severity_rank())
    }

    /// Whether `/assets/v2/export` completed cleanly with zero errors.
    pub fn assets_complete(&self) -> bool {
        self.assets_error.is_none()
    }

    /// Whether `/vulns/export` completed cleanly with zero errors.
    pub fn vulns_complete(&self) -> bool {
        self.vulns_error.is_none()
    }

    /// Whether both `/assets/v2/export` and `/vulns/export` completed cleanly with zero errors.
    pub fn exports_complete(&self) -> bool {
        self.assets_error.is_none() && self.vulns_error.is_none()
    }
}

/// Derives a deterministic, deployment-prefixed `external_key` (`<= 160` chars) for one Tenable VM
/// finding so vulnerabilities register sync never violates `CHECK (length(external_key) BETWEEN 1 AND 160)`.
pub fn finding_external_key(deployment: Deployment, finding: &TenableFinding) -> String {
    let raw = match (finding.port, finding.protocol.as_deref()) {
        (Some(port), Some(protocol)) if !protocol.is_empty() => format!(
            "tenable_vm:{}:{}:{}:{port}/{}",
            deployment.as_str(),
            finding.asset_uuid,
            finding.plugin_id,
            protocol.to_ascii_lowercase()
        ),
        (Some(port), _) => format!(
            "tenable_vm:{}:{}:{}:{port}",
            deployment.as_str(),
            finding.asset_uuid,
            finding.plugin_id,
        ),
        (None, _) => format!(
            "tenable_vm:{}:{}:{}",
            deployment.as_str(),
            finding.asset_uuid,
            finding.plugin_id,
        ),
    };
    cap_external_key(&raw)
}

/// Deterministically caps an external key to [`EXTERNAL_KEY_MAX`] (160) characters using a 16-hex
/// SHA-256 suffix while preserving the leading `tenable_vm:{deployment}:` prefix required by
/// `close_missing_key_prefixes`.
pub fn cap_external_key(raw: &str) -> String {
    if raw.chars().count() <= EXTERNAL_KEY_MAX {
        return raw.to_owned();
    }
    let digest = &sha256_hex(raw.as_bytes())[..16];
    let suffix = format!(":{digest}");
    let max_prefix_chars = EXTERNAL_KEY_MAX - suffix.chars().count();
    let prefix: String = raw.chars().take(max_prefix_chars).collect();
    format!("{prefix}{suffix}")
}
