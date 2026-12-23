//! Observed Snyk REST API (`2024-10-15`) domain types, regional endpoint definitions,
//! permission constants, and run inputs recorded in receipts for offline replay.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use utoipa::ToSchema;

use crate::connector_contract::CoverageReason;

/// Snyk custom-role / Group Viewer permission required to read organizations (`GET /orgs`).
pub(crate) const PERM_VIEW_ORG: &str = "View Organization (org.read)";

/// Snyk permission required to read targets (`GET /orgs/{org_id}/targets`) and projects
/// (`GET /orgs/{org_id}/projects`).
pub(crate) const PERM_VIEW_PROJECTS: &str = "View Projects (org.project.read)";

/// Additional Snyk permission required alongside `org.read` and `org.project.read` to read
/// issues (`GET /orgs/{org_id}/issues`).
pub(crate) const PERM_VIEW_PROJECT_HISTORY: &str =
    "View Project history (org.project.snapshot.read)";

/// Read-only permissions required for `snyk.repositories-monitored@1`.
pub(crate) const MONITORED_PERMISSIONS: [&str; 2] = [PERM_VIEW_ORG, PERM_VIEW_PROJECTS];

/// Read-only permissions required for `snyk.critical-high-within-sla@1`.
pub(crate) const SLA_PERMISSIONS: [&str; 3] =
    [PERM_VIEW_ORG, PERM_VIEW_PROJECTS, PERM_VIEW_PROJECT_HISTORY];

/// Official Snyk regional REST API deployments.
/// Source: <https://docs.snyk.io/developer-tools/snyk-api/rest-api/about-the-rest-api.md#api-urls>
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[schema(as = SnykRegion)]
pub enum Region {
    #[serde(rename = "SNYK-US-01")]
    Us01,
    #[serde(rename = "SNYK-US-02")]
    Us02,
    #[serde(rename = "SNYK-EU-01")]
    Eu01,
    #[serde(rename = "SNYK-AU-01")]
    Au01,
}

impl Region {
    /// Every official Snyk regional deployment.
    pub const ALL: [Self; 4] = [Self::Us01, Self::Us02, Self::Eu01, Self::Au01];

    /// Parses an operator-supplied region identifier (trims whitespace and normalizes ASCII case).
    pub fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_uppercase();
        match normalized.as_str() {
            "SNYK-US-01" => Some(Self::Us01),
            "SNYK-US-02" => Some(Self::Us02),
            "SNYK-EU-01" => Some(Self::Eu01),
            "SNYK-AU-01" => Some(Self::Au01),
            _ => None,
        }
    }

    /// Canonical Snyk region identifier (for example `SNYK-US-01`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us01 => "SNYK-US-01",
            Self::Us02 => "SNYK-US-02",
            Self::Eu01 => "SNYK-EU-01",
            Self::Au01 => "SNYK-AU-01",
        }
    }

    /// Official Snyk REST API hostname for this region.
    pub const fn api_host(self) -> &'static str {
        match self {
            Self::Us01 => "api.snyk.io",
            Self::Us02 => "api.us.snyk.io",
            Self::Eu01 => "api.eu.snyk.io",
            Self::Au01 => "api.au.snyk.io",
        }
    }

    /// Official Snyk REST API base URL for this region (`https://<host>/rest`).
    pub const fn api_base_url(self) -> &'static str {
        match self {
            Self::Us01 => "https://api.snyk.io/rest",
            Self::Us02 => "https://api.us.snyk.io/rest",
            Self::Eu01 => "https://api.eu.snyk.io/rest",
            Self::Au01 => "https://api.au.snyk.io/rest",
        }
    }

    /// Parsed official Snyk REST API origin and `/rest` base path for this region.
    pub fn api_origin(self) -> Url {
        Url::parse(self.api_base_url()).expect("static official Snyk regional base URL is valid")
    }
}

impl fmt::Display for Region {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validates that `url` targets one of the four official Snyk HTTPS regional REST API hosts with
/// no userinfo, no explicit non-default port, no query, no fragment, and strictly the `/rest`
/// base path.
pub(crate) fn is_official_origin(url: &Url) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "/rest" | "/rest/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let Some(Host::Domain(domain)) = url.host() else {
        return false;
    };
    Region::ALL
        .iter()
        .any(|region| domain.eq_ignore_ascii_case(region.api_host()))
}

/// Validates and canonicalizes a Snyk organization UUID (`8-4-4-4-12` hex, canonical lowercase).
pub(crate) fn parse_org_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let valid = bytes.iter().enumerate().all(|(idx, byte)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    });
    valid.then(|| trimmed.to_ascii_lowercase())
}

/// Why reading Snyk failed or stopped early. Never contains tokens or secret paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceError {
    /// The API token file could not be read, is not a regular file, exceeds 64 KiB, or holds no
    /// usable token.
    SecretUnreadable,
    /// Snyk refused the Service Account API token (HTTP 401), including wrong regional host or
    /// non-Enterprise plan token.
    Authentication,
    /// Snyk refused access to an endpoint due to missing read permissions (HTTP 403).
    PermissionDenied,
    /// The configured Snyk organization ID was not found (HTTP 404).
    OrgNotFound,
    /// Snyk rate-limited requests (HTTP 429) beyond retry budget or run deadline.
    RateLimited,
    /// Pagination stopped early due to a later-page failure, repeated cursor cycle, empty next
    /// link, page cap exhaustion, or run deadline expiry mid-listing.
    PaginationGap,
    /// Snyk was unreachable, returned 5xx/redirect/unexpected 4xx, or timed out on page 1.
    Unavailable,
    /// Snyk returned HTTP 400, malformed JSON, missing required fields, invalid timestamps, or an
    /// untrusted cross-origin `links.next` URL.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

impl SourceError {
    /// Maps a Snyk read failure to the provider-neutral connector coverage reason.
    pub const fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::Authentication => CoverageReason::CredentialRefused,
            Self::SecretUnreadable
            | Self::OrgNotFound
            | Self::Unavailable
            | Self::InvalidResponse
            | Self::ResponseTooLarge => CoverageReason::SourceUnavailable,
        }
    }

    const fn severity_rank(self) -> u8 {
        match self {
            Self::SecretUnreadable => 0,
            Self::Authentication => 1,
            Self::OrgNotFound => 2,
            Self::PermissionDenied => 3,
            Self::RateLimited => 4,
            Self::PaginationGap => 5,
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
                "the Snyk API token file could not be read or holds no usable token"
            }
            Self::Authentication => {
                "Snyk refused the API token (HTTP 401); verify the token is active, belongs to a Snyk Enterprise plan, and matches the configured SNYK region"
            }
            Self::PermissionDenied => {
                "Snyk denied access to a required read endpoint (HTTP 403); grant Group Viewer or a custom read-only role with org.read, org.project.read, and org.project.snapshot.read"
            }
            Self::OrgNotFound => "the configured Snyk organization ID was not found (HTTP 404)",
            Self::RateLimited => "Snyk rate-limited collection requests (HTTP 429)",
            Self::PaginationGap => "Snyk paginated listing ended before all pages were read",
            Self::Unavailable => "the Snyk REST API could not be reached",
            Self::InvalidResponse => "Snyk returned an invalid or untrusted response",
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        })
    }
}

impl std::error::Error for SourceError {}

/// One accessible Snyk organization returned by `GET /orgs` or `GET /orgs/{org_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykOrg {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default)]
    pub is_personal: bool,
}

/// One Snyk target (typically an imported code repository) returned by
/// `GET /orgs/{org_id}/targets?exclude_empty=false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykTarget {
    pub id: String,
    pub org_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub is_private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}

/// One Snyk project returned by `GET /orgs/{org_id}/projects`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykProject {
    pub id: String,
    pub org_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub name: String,
    /// Normalized lowercase Snyk project status (`"active"` or `"inactive"`).
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurring_test_frequency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    /// Effective latest scan timestamp: maximum of present timestamps among
    /// `meta.latest_issue_counts.updated_at`, `meta.latest_dependency_total.updated_at`, and
    /// `meta.cli_monitored_at`. `None` when all three are absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scanned_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_counts_updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_total_updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_monitored_at: Option<DateTime<Utc>>,
}

/// One CVE, CWE, or Snyk vulnerability advisory reference on an issue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykProblem {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// One severity / CVSS assessment attached to a Snyk issue.
/// Scores are normalized into integer tenths (`0..=100`) so receipts replay deterministically
/// without floating-point equality ambiguity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykSeverity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_tenths: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// One open project security issue returned by `GET /orgs/{org_id}/issues?status=open`
/// (filtered client-side to `scan_item.type == "project"` and non-license issues).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykIssue {
    pub id: String,
    pub org_id: String,
    pub key: String,
    pub title: String,
    /// Truncated raw advisory description kept in memory for vulnerabilities register sync and
    /// omitted from persisted `snyk_runs.receipt` JSONB.
    #[serde(default, skip_serializing)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_type: Option<String>,
    /// Normalized lowercase effective severity (`critical`, `high`, `medium`, `low`, `info`).
    pub effective_severity_level: String,
    /// Normalized lowercase status (`open` or `resolved`).
    pub status: String,
    #[serde(default)]
    pub ignored: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_id: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_status: Option<String>,
    pub scan_item_id: String,
    /// Normalized lowercase scan item type (`project` or `environment`).
    pub scan_item_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<SnykProblem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub severities: Vec<SnykSeverity>,
    #[serde(default)]
    pub fix_available: bool,
}

/// One code repository expected to be monitored, captured from connected SCM connectors at run
/// time so offline replay never reads the database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedRepository {
    pub provider: String,
    pub canonical_slug: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
}

/// Active Open Compliance dual-control disposition taking a finding out of
/// `snyk.critical-high-within-sla@1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnykVulnerabilityDisposition)]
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

/// Operator-configured parameters for `snyk.repositories-monitored@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoredParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_window_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_scope_repositories: Vec<String>,
}

/// Operator-configured parameters for `snyk.critical-high-within-sla@1`.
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
    pub in_scope_repositories: Vec<String>,
}

/// Combined operator settings recorded on a Snyk run receipt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnykParameters {
    #[serde(default)]
    pub monitored: MonitoredParameters,
    #[serde(default)]
    pub sla: SlaParameters,
}

impl SnykParameters {
    /// Builds matching `MonitoredParameters` and `SlaParameters` for scenarios where both rules
    /// share the same scan window and repository override list.
    pub fn uniform(
        scan_window_days: Option<u16>,
        critical_days: Option<u16>,
        high_days: Option<u16>,
        in_scope_repositories: Vec<String>,
    ) -> Self {
        Self {
            monitored: MonitoredParameters {
                scan_window_days,
                in_scope_repositories: in_scope_repositories.clone(),
            },
            sla: SlaParameters {
                critical_days,
                high_days,
                scan_window_days,
                in_scope_repositories,
            },
        }
    }
}

/// Per-organization listing errors captured during a multi-org run so partial failures preserve
/// healthy org observations while blocking false passes or false auto-closures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgObservationError {
    pub org_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projects_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues_error: Option<SourceError>,
}

/// Everything one Snyk collection run observed, stored in the run receipt for deterministic
/// offline replay. Never holds tokens, secret paths, or raw authorization headers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inputs {
    pub region: Region,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_org_id: Option<String>,
    pub observed_at: DateTime<Utc>,
    pub parameters: SnykParameters,
    #[serde(default)]
    pub expected_repositories: Vec<ExpectedRepository>,
    /// Source-control connectors set up for this workspace whose settings were refused at
    /// startup, as provider names. Their repositories are missing from `expected_repositories`,
    /// so a scope that does not come from the operator's own list is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_scms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_dispositions: Vec<DisposedVulnerability>,
    #[serde(default)]
    pub missing_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orgs_error: Option<SourceError>,
    #[serde(default)]
    pub orgs: Vec<SnykOrg>,
    #[serde(default)]
    pub targets: Vec<SnykTarget>,
    #[serde(default)]
    pub projects: Vec<SnykProject>,
    #[serde(default)]
    pub issues: Vec<SnykIssue>,
    #[serde(default)]
    pub org_errors: Vec<OrgObservationError>,
}

impl Inputs {
    /// Returns every source error affecting `snyk.repositories-monitored@1` (organizations,
    /// targets, and projects — excluding `/issues`).
    pub fn monitored_errors(&self) -> Vec<SourceError> {
        let mut errors = Vec::new();
        if let Some(error) = self.orgs_error {
            errors.push(error);
        }
        for org_error in &self.org_errors {
            if let Some(error) = org_error.targets_error {
                errors.push(error);
            }
            if let Some(error) = org_error.projects_error {
                errors.push(error);
            }
        }
        errors
    }

    /// Returns every source error observed across organizations, targets, projects, and issues.
    pub fn all_errors(&self) -> Vec<SourceError> {
        let mut errors = self.monitored_errors();
        for org_error in &self.org_errors {
            if let Some(error) = org_error.issues_error {
                errors.push(error);
            }
        }
        errors
    }

    /// Whether `target` occurred on any endpoint in this run.
    pub fn has_error(&self, target: SourceError) -> bool {
        self.orgs_error == Some(target)
            || self.org_errors.iter().any(|entry| {
                entry.targets_error == Some(target)
                    || entry.projects_error == Some(target)
                    || entry.issues_error == Some(target)
            })
    }

    /// Highest-precedence source error across all endpoints for connection health and SLA
    /// evaluation.
    pub fn primary_error(&self) -> Option<SourceError> {
        self.all_errors()
            .into_iter()
            .min_by_key(|error| error.severity_rank())
    }

    /// Highest-precedence source error affecting repository scan monitoring (orgs, targets,
    /// projects).
    pub fn primary_monitored_error(&self) -> Option<SourceError> {
        self.monitored_errors()
            .into_iter()
            .min_by_key(|error| error.severity_rank())
    }

    /// Whether every accessible organization's targets listing completed with zero errors.
    /// Returns `false` when Snyk returned zero accessible organizations (`orgs.is_empty()`),
    /// because no `/targets` listing was executed.
    pub fn targets_complete(&self) -> bool {
        !self.orgs.is_empty()
            && self.orgs_error.is_none()
            && self
                .org_errors
                .iter()
                .all(|entry| entry.targets_error.is_none())
    }

    /// Whether the projects listing for `org_id` completed with zero errors.
    pub fn projects_complete_for_org(&self, org_id: &str) -> bool {
        self.orgs.iter().any(|org| org.id == org_id)
            && self
                .org_errors
                .iter()
                .find(|entry| entry.org_id == org_id)
                .is_none_or(|entry| entry.projects_error.is_none())
    }

    /// Whether every accessible organization's projects listing completed with zero errors.
    /// Returns `false` when Snyk returned zero accessible organizations (`orgs.is_empty()`).
    pub fn projects_complete(&self) -> bool {
        !self.orgs.is_empty()
            && self.orgs_error.is_none()
            && self
                .org_errors
                .iter()
                .all(|entry| entry.projects_error.is_none())
    }

    /// Whether every accessible organization's issues listing completed with zero errors.
    /// Returns `false` when Snyk returned zero accessible organizations (`orgs.is_empty()`).
    pub fn issues_complete(&self) -> bool {
        !self.orgs.is_empty()
            && self.orgs_error.is_none()
            && self
                .org_errors
                .iter()
                .all(|entry| entry.issues_error.is_none())
    }

    /// Whether orgs, targets, projects, and issues all completed with zero errors.
    pub fn all_listings_complete(&self) -> bool {
        self.orgs_error.is_none() && self.org_errors.is_empty()
    }
}
