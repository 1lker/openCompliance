//! Pure evaluation rules, catalog metadata, test settings, portable replay judge, and offline
//! receipt for Microsoft Defender for Endpoint (`microsoft-defender-endpoint-sensor-coverage@1`).
//!
//! Joins the workspace's recorded device roster with Defender machines from
//! `GET https://api.security.microsoft.com/api/machines` by Microsoft Entra device ID
//! (`aadDeviceId`) or exact hostname (`computerDnsName`), checking `onboardingStatus` and
//! `lastSeen`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Failure;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
    },
    device_roster::{
        Device, Platform, Recorded, normalize_entra_device_id, normalize_hostname, normalize_serial,
    },
    test_settings::{
        self, Fixed, Kind, Parameter, RuleParameters, Settings as TestSettings, Sourced,
        State as SettingState,
    },
};

/// Connector provider identifier for Microsoft Defender for Endpoint.
pub const PROVIDER: Provider = Provider::MicrosoftDefenderEndpoint;
/// Narrowest WindowsDefenderATP application permission required to list machines.
pub const MACHINE_READ_ALL_PERMISSION: &str = "Machine.Read.All";
/// Narrowest WindowsDefenderATP application permission required to read vulnerability assessments and catalog entries.
pub const VULNERABILITY_READ_ALL_PERMISSION: &str = "Vulnerability.Read.All";
/// Narrowest Microsoft Graph application permission required to read Defender security alerts (`alerts_v2`).
pub const SECURITY_ALERT_READ_ALL_PERMISSION: &str = "SecurityAlert.Read.All";
/// Narrowest Microsoft Graph application permission required to read Defender XDR security incidents.
pub const SECURITY_INCIDENT_READ_ALL_PERMISSION: &str = "SecurityIncident.Read.All";
/// Optional Microsoft Graph application permission for advanced hunting telemetry (`DeviceInfo` / `DeviceTvmSoftwareVulnerabilitiesKB`).
pub const THREAT_HUNTING_READ_ALL_PERMISSION: &str = "ThreatHunting.Read.All";
/// Every permission the sensor coverage rule requires.
pub const PERMISSIONS: [&str; 1] = [MACHINE_READ_ALL_PERMISSION];
/// Current rule version recorded on checks and receipts.
pub const RULE_VERSION: &str = "microsoft-defender-endpoint-sensor-coverage@1";
/// Collector version string recorded on every check run.
pub const COLLECTOR_VERSION: &str = "microsoft-defender-endpoint-collector@1";
pub(crate) const SOURCE: &str = "Microsoft Defender for Endpoint API";
pub(crate) const GRAPH_SOURCE: &str = "Microsoft Graph Security API";

/// Microsoft's documented inactivity window: devices that stopped reporting for more than 7 days
/// are marked inactive on Defender's device health tile.
pub const DEFAULT_MAX_DAYS_SINCE_LAST_SEEN: u16 = 7;
pub(crate) const DEFAULT_MAX_DAYS_SOURCE: &str =
    "Microsoft Defender for Endpoint: Check the device health";
pub const DEFAULT_MAX_DAYS_URL: &str =
    "https://learn.microsoft.com/en-us/defender-endpoint/check-sensor-status";

/// Research parameter names reported in observations and `missing_parameters`.
pub(crate) const MAX_DAYS_PARAMETER_NAME: &str = "maxDaysSinceLastSeen";
pub(crate) const EXCLUDED_DEVICE_NAMES_PARAMETER_NAME: &str = "excludedDeviceNames";

pub const RULE: RuleIdentity = RuleIdentity {
    id: "microsoft-defender-endpoint-sensor-coverage",
    version: RULE_VERSION,
    provider: PROVIDER,
    permissions: &PERMISSIONS,
    check_prefix: "microsoft-defender-endpoint-sensor-coverage",
    record_addressed: true,
    title: "Every managed computer is onboarded to Defender for Endpoint and reporting",
    statement: "Every managed computer on the workspace's device roster (excluding operator-approved exemptions) must match a Microsoft Defender for Endpoint machine with onboardingStatus Onboarded and lastSeen within the configured reporting window.",
};

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Managed computers on the workspace's device roster matched against Microsoft Defender for Endpoint machines of one tenant.",
    how_to_fix: "Onboard the listed computers to Microsoft Defender for Endpoint (for example with an Intune endpoint detection and response policy) and verify that they report. Where a device's last contact is dated in the future, check the clock of the server that runs Open Compliance first, then the device's own clock, and let the device report again. When evidence is insufficient, grant the Entra app registration the WindowsDefenderATP application permission Machine.Read.All with admin consent, authenticate with scope https://api.securitycenter.microsoft.com/.default, connect a complete device roster source, and confirm Excluded device names in this test's Settings section.",
    versions: &[RuleVersion {
        version: RULE_VERSION,
        checks: "Lists every machine of the tenant from GET https://api.security.microsoft.com/api/machines and joins them with the workspace's latest recorded device roster by Microsoft Entra device ID (aadDeviceId) or exact hostname (computerDnsName), checking onboardingStatus and lastSeen.",
        passes_when: "At least one managed computer is in scope, and every in-scope computer (excluding configured exempt device names) matches a unique Defender machine with onboardingStatus Onboarded and lastSeen within the last-seen window.",
        fails_when: "Any in-scope computer has no matching Defender machine (including computers outside the tenant's retention period), matches a machine whose onboardingStatus is CanBeOnboarded or Unsupported, or was last seen longer ago than the last-seen window.",
        insufficient_when: "The app lacks Machine.Read.All or admin consent, the token audience is wrong, the machines API returns HTTP 404 (no machines in retention) or fails/throttles/stops mid-pagination, no complete device roster is recorded, a computer cannot be matched unambiguously or reports InsufficientInfo or an unknown or future lastSeen, no computer is in scope, or a failing excludable computer awaits the Excluded device names setting.",
        ..RuleVersion::BASE
    }],
};

/// Longest whole days since a machine's last full report (`lastSeen`) to count as reporting.
pub const MAX_DAYS_SINCE_LAST_SEEN: Parameter = Parameter {
    key: "max_days_since_last_seen",
    label: "Last-seen window",
    description: "Longest whole days since a Defender machine's last full report for it to count as reporting.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_MAX_DAYS_SINCE_LAST_SEEN),
        source: DEFAULT_MAX_DAYS_SOURCE,
        version: DEFAULT_MAX_DAYS_URL,
    }),
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Hostnames or serial numbers the operator approved as out of scope or exempt.
pub const EXCLUDED_DEVICE_NAMES: Parameter = Parameter {
    key: "excluded_device_names",
    label: "Excluded device names",
    description: "Device hostnames or serial numbers the operator approved as out of scope or exempt.",
    kind: Kind::Names,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "laptop-01.corp.example or C02ABC123",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[MAX_DAYS_SINCE_LAST_SEEN, EXCLUDED_DEVICE_NAMES],
};

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_machines,
};

/// Why the Defender machines listing could not be read in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointSourceError)]
pub enum SourceError {
    /// Credential file unreadable, non-RSA private key, or Entra refused the app credentials.
    Authentication,
    /// Admin consent for `Machine.Read.All` was not granted at the token endpoint.
    ConsentMissing,
    /// Defender rejected the bearer token with HTTP 401 (expired or invalid token).
    Unauthorized,
    /// Defender denied access (HTTP 403 or missing application role) for `Machine.Read.All`.
    PermissionDenied,
    /// Token audience did not match `https://api.securitycenter.microsoft.com/.default`.
    WrongAudience,
    /// Page-1 HTTP 404: no machines reported within the tenant's retention period. Treated as an
    /// empty list and insufficient evidence, never a pass.
    NoMachinesInRetention,
    /// Tenant lacks the required Microsoft Defender XDR / MDE Plan 2 / MDVM licence or
    /// provisioning (403 licence error or Graph security 404).
    OutOfLicence,
    /// Preview or endpoint path returned HTTP 404 (for example `DeviceAuthenticatedScanDefinitions`
    /// unavailable on this tenant).
    EndpointNotFound,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// Pagination failed after page 1 (including a full page whose `$skip` follow-up fails or
    /// returns HTTP 404) or `@odata.nextLink` was cross-origin, malformed, or repeated.
    PaginationGap,
    /// Network, timeout, 5xx, or transient token endpoint outage.
    Unavailable,
    /// Page 1 returned malformed JSON or omitted the `value` array.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// Maps a Defender source error to the connector contract coverage reason.
pub fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::ConsentMissing
        | SourceError::PermissionDenied
        | SourceError::WrongAudience => CoverageReason::MissingPermission,
        SourceError::OutOfLicence => CoverageReason::OutOfLicence,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication | SourceError::Unauthorized => {
            CoverageReason::CredentialRefused
        }
        SourceError::NoMachinesInRetention
        | SourceError::EndpointNotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Whether `Machine.Read.All` was accepted on the latest run (`None` before Defender answered).
pub fn permission_granted(inputs: &Inputs, failure: Option<Failure>) -> Option<bool> {
    if failure == Some(Failure::ConsentMissing) {
        return Some(false);
    }
    if failure.is_some() {
        return None;
    }
    match inputs.machines_error {
        None | Some(SourceError::NoMachinesInRetention) => Some(true),
        Some(
            SourceError::ConsentMissing
            | SourceError::PermissionDenied
            | SourceError::WrongAudience,
        ) => Some(false),
        Some(_) => (!inputs.machines.is_empty()).then_some(true),
    }
}

/// Effective settings for one evaluation of the Defender sensor coverage rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointSettings)]
pub struct Settings {
    /// Longest whole days since `lastSeen` for an onboarded machine to count as reporting.
    pub max_days_since_last_seen: u16,
    /// `None` while `excluded_device_names` is unset; `Some(list)` once confirmed empty (`none`)
    /// or populated by an operator.
    #[schema(required = true)]
    pub excluded_device_names: Option<Vec<String>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_days_since_last_seen: DEFAULT_MAX_DAYS_SINCE_LAST_SEEN,
            excluded_device_names: None,
        }
    }
}

impl Settings {
    /// Extracts the typed rule settings from resolved [`TestSettings`].
    pub fn from_test_settings(settings: &TestSettings) -> Option<Self> {
        let max_days_since_last_seen = settings.days(MAX_DAYS_SINCE_LAST_SEEN.key)?;
        let excluded_device_names = settings.names(EXCLUDED_DEVICE_NAMES.key);
        Some(Self {
            max_days_since_last_seen,
            excluded_device_names,
        })
    }
}

/// One machine record returned by `GET /api/machines`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointMachine)]
pub struct Machine {
    pub id: String,
    #[schema(required = true)]
    pub computer_dns_name: Option<String>,
    #[schema(required = true)]
    pub aad_device_id: Option<String>,
    #[schema(required = true)]
    pub os_platform: Option<String>,
    #[schema(required = true)]
    pub version: Option<String>,
    #[schema(required = true)]
    pub onboarding_status: Option<String>,
    #[schema(required = true)]
    pub health_status: Option<String>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    #[schema(required = true)]
    pub exposure_level: Option<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub device_value: Option<String>,
    #[serde(default)]
    pub machine_tags: Vec<String>,
}

/// Structured metadata for one Microsoft Graph `security.alert` from `GET /v1.0/security/alerts_v2`.
/// Free-text descriptions, comments, recommended actions, and evidence payloads are never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityAlert {
    pub id: String,
    #[serde(default)]
    pub incident_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub service_source: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub determination: Option<String>,
    #[serde(default)]
    pub assigned_to: Option<String>,
    #[serde(default)]
    pub created_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_date_time_unparseable: bool,
    #[serde(default)]
    pub last_update_date_time: Option<DateTime<Utc>>,
}

/// Structured metadata for one Microsoft Graph `security.incident` from `GET /v1.0/security/incidents`.
/// Raw free-text alert payloads are never stored; when `$expand=alerts` is requested, only each
/// alert's normalized `serviceSource` enum string is captured in `alert_service_sources`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityIncident {
    pub id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub assigned_to: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub determination: Option<String>,
    #[serde(default)]
    pub created_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_date_time_unparseable: bool,
    #[serde(default)]
    pub last_update_date_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub incident_web_url: Option<String>,
    #[serde(default)]
    pub alert_service_sources: Option<Vec<String>>,
    #[serde(default)]
    pub alerts_truncated: bool,
}

/// One scan history record from `POST /api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticatedScanHistoryEntry {
    #[serde(default)]
    pub last_scanned: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_scanned_unparseable: bool,
    #[serde(default)]
    pub scan_status: Option<String>,
}

/// Sanitized Authenticated Network Device Scan definition from `GET /api/DeviceAuthenticatedScanDefinitions`.
/// SNMP authentication payloads (`scanAuthenticationParams`, community strings, SNMPv3 secrets) are
/// discarded at the wire boundary and never enter this struct.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticatedScanDefinition {
    pub id: String,
    #[serde(default)]
    pub scan_type: Option<String>,
    #[serde(default)]
    pub is_active: Option<bool>,
    #[serde(default)]
    pub interval_in_hours: Option<u32>,
    #[serde(default)]
    pub interval_in_hours_invalid: bool,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub history: Vec<AuthenticatedScanHistoryEntry>,
    #[serde(default)]
    pub history_error: Option<SourceError>,
}

/// Optional aggregated `DeviceInfo` summary from Microsoft Graph `POST /v1.0/security/runHuntingQuery`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceInfoHuntingSummary {
    pub total_devices: u32,
    pub unmanaged_devices: u32,
    #[serde(default)]
    pub newest_timestamp: Option<DateTime<Utc>>,
}

/// Compact summary of paginated `GET /api/machines/SoftwareVulnerabilitiesByMachine` reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SoftwareVulnerabilitiesSummary {
    pub pages_read: u32,
    pub record_count: u64,
    pub distinct_device_count: u32,
    #[serde(default)]
    pub latest_seen_at: Option<DateTime<Utc>>,
}

/// One CVE metadata entry returned by `GET /api/vulnerabilities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VulnerabilityEntry {
    pub id: String,
    #[serde(default)]
    pub published_on: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_on: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_on_invalid: bool,
}

/// Full offline inputs captured for one Defender run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointInputs)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub roster: Option<Recorded>,
    pub machines: Vec<Machine>,
    #[schema(required = true)]
    pub machines_error: Option<SourceError>,
    pub missing_permissions: Vec<String>,
}

/// Overall check outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub fn from_contract(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::InsufficientEvidence | ContractOutcome::NotApplicable => {
                Self::InsufficientEvidence
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Key that matched a managed computer on the device roster to a Defender machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointMatchedBy)]
pub enum MatchedBy {
    EntraDeviceId,
    Hostname,
}

/// Per-computer evaluation standing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointComputerStanding)]
pub enum Standing {
    /// Matched a Defender machine with `onboardingStatus = Onboarded` and `lastSeen` within window.
    Onboarded,
    /// Matched a Defender machine reporting `CanBeOnboarded` or `Unsupported`.
    NotOnboarded,
    /// Matched an `Onboarded` machine whose `lastSeen` is older than the reporting window.
    Stale,
    /// Had an Entra device ID or hostname, but matched no Defender machine (including computers
    /// outside the tenant's retention period).
    Unmatched,
    /// Matched a Defender machine whose `onboardingStatus` was `InsufficientInfo`, empty, or
    /// unrecognized.
    OnboardingUnknown,
    /// Matched an `Onboarded` machine whose `lastSeen` timestamp was absent, unparseable or in the
    /// future.
    LastSeenUnknown,
    /// Matched multiple Defender machines, or collided with another roster computer on one
    /// machine ID.
    Ambiguous,
    /// Roster computer carried neither an Entra device ID nor a hostname (for example, a
    /// serial-number-only roster).
    NoMatchKey,
    /// Roster device had an unmapped or missing operating system platform (`Platform::Other`).
    PlatformUnknown,
    /// Excluded by `excludedDeviceNames` (matching normalized hostname or serial number).
    Excluded,
    /// Non-computer mobile or browser-OS platform out of scope for desktop EDR coverage.
    OutOfScope,
}

impl Standing {
    fn is_failing(self) -> bool {
        matches!(self, Self::NotOnboarded | Self::Stale | Self::Unmatched)
    }

    fn is_undecided(self) -> bool {
        matches!(
            self,
            Self::OnboardingUnknown
                | Self::LastSeenUnknown
                | Self::Ambiguous
                | Self::NoMatchKey
                | Self::PlatformUnknown
        )
    }
}

/// Evidence recorded for one managed device from the roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointComputerResult)]
pub struct ComputerResult {
    pub device_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub entra_device_id: Option<String>,
    pub platform: Platform,
    #[schema(required = true)]
    pub matched_machine_id: Option<String>,
    #[schema(required = true)]
    pub matched_by: Option<MatchedBy>,
    #[schema(required = true)]
    pub onboarding_status: Option<String>,
    #[schema(required = true)]
    pub health_status: Option<String>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
    pub standing: Standing,
    pub reason: String,
}

/// A managed computer on the device roster with no matching Defender machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointUnmatchedComputer)]
pub struct UnmatchedComputer {
    pub device_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub entra_device_id: Option<String>,
    pub platform: Platform,
}

/// A Defender machine not uniquely matched to any managed computer on the device roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointUnmatchedMachine)]
pub struct UnmatchedMachine {
    pub machine_id: String,
    #[schema(required = true)]
    pub computer_dns_name: Option<String>,
    #[schema(required = true)]
    pub aad_device_id: Option<String>,
    #[schema(required = true)]
    pub os_platform: Option<String>,
    #[schema(required = true)]
    pub onboarding_status: Option<String>,
    #[schema(required = true)]
    pub health_status: Option<String>,
    #[schema(required = true)]
    pub last_seen: Option<DateTime<Utc>>,
}

/// Full assessment produced by [`assess`] and persisted inside the run's receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = MicrosoftDefenderEndpointAssessment)]
pub struct Assessment {
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    #[schema(required = true)]
    pub roster_source: Option<String>,
    #[schema(required = true)]
    pub roster_as_of: Option<DateTime<Utc>>,
    pub in_scope: u32,
    pub onboarded: u32,
    pub not_onboarded: u32,
    pub stale: u32,
    pub unmatched: u32,
    pub undecided: u32,
    pub excluded: u32,
    pub computers: Vec<ComputerResult>,
    pub unmatched_computers: Vec<UnmatchedComputer>,
    pub unmatched_machines: Vec<UnmatchedMachine>,
}

/// Constant-size summary recorded in `CheckResult.judged` so portable check exports always fit
/// within 64 KiB and replay deterministically with the recorded settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgedInputs {
    /// False on any API error (including HTTP 404), auth failure, or missing/incomplete roster.
    pub judged: bool,
    pub unknown_platform: u32,
    pub excluded: u32,
    pub onboarded_excludable: u32,
    pub oldest_onboarded_excludable_last_seen: Option<DateTime<Utc>>,
    pub onboarded_unexcludable: u32,
    pub oldest_onboarded_unexcludable_last_seen: Option<DateTime<Utc>>,
    pub failing_excludable: u32,
    pub failing_unexcludable: u32,
    pub undecided: u32,
}

impl JudgedInputs {
    /// Summarizes one evaluated run into constant-size judged inputs.
    pub fn of(inputs: &Inputs, assessment: &Assessment) -> Self {
        let roster_complete = inputs
            .roster
            .as_ref()
            .is_some_and(|recorded| recorded.roster.complete);
        if inputs.machines_error.is_some() || !roster_complete {
            return Self::default();
        }
        let mut judged = Self {
            judged: true,
            ..Self::default()
        };
        for computer in &assessment.computers {
            let excludable = is_excludable_names(&computer.name, &computer.serial_number);
            match computer.standing {
                Standing::OutOfScope => {}
                Standing::PlatformUnknown => {
                    judged.unknown_platform = judged.unknown_platform.saturating_add(1);
                }
                Standing::Excluded => {
                    judged.excluded = judged.excluded.saturating_add(1);
                }
                Standing::Onboarded | Standing::Stale => {
                    if let Some(last_seen) = computer.last_seen {
                        if excludable {
                            judged.onboarded_excludable =
                                judged.onboarded_excludable.saturating_add(1);
                            judged.oldest_onboarded_excludable_last_seen = Some(
                                judged
                                    .oldest_onboarded_excludable_last_seen
                                    .map_or(last_seen, |oldest| oldest.min(last_seen)),
                            );
                        } else {
                            judged.onboarded_unexcludable =
                                judged.onboarded_unexcludable.saturating_add(1);
                            judged.oldest_onboarded_unexcludable_last_seen = Some(
                                judged
                                    .oldest_onboarded_unexcludable_last_seen
                                    .map_or(last_seen, |oldest| oldest.min(last_seen)),
                            );
                        }
                    } else {
                        judged.undecided = judged.undecided.saturating_add(1);
                    }
                }
                Standing::NotOnboarded | Standing::Unmatched => {
                    if excludable {
                        judged.failing_excludable = judged.failing_excludable.saturating_add(1);
                    } else {
                        judged.failing_unexcludable = judged.failing_unexcludable.saturating_add(1);
                    }
                }
                Standing::OnboardingUnknown
                | Standing::LastSeenUnknown
                | Standing::Ambiguous
                | Standing::NoMatchKey => {
                    judged.undecided = judged.undecided.saturating_add(1);
                }
            }
        }
        judged
    }

    /// Verifies internal consistency using checked arithmetic (no u32 overflow, timestamp presence
    /// matches counts, and unjudged records carry only zeroes).
    pub fn consistent(&self) -> bool {
        if !self.judged {
            return self.unknown_platform == 0
                && self.excluded == 0
                && self.onboarded_excludable == 0
                && self.oldest_onboarded_excludable_last_seen.is_none()
                && self.onboarded_unexcludable == 0
                && self.oldest_onboarded_unexcludable_last_seen.is_none()
                && self.failing_excludable == 0
                && self.failing_unexcludable == 0
                && self.undecided == 0;
        }
        if (self.onboarded_excludable > 0) != self.oldest_onboarded_excludable_last_seen.is_some()
            || (self.onboarded_unexcludable > 0)
                != self.oldest_onboarded_unexcludable_last_seen.is_some()
        {
            return false;
        }
        [
            self.unknown_platform,
            self.excluded,
            self.onboarded_excludable,
            self.onboarded_unexcludable,
            self.failing_excludable,
            self.failing_unexcludable,
            self.undecided,
        ]
        .into_iter()
        .try_fold(0u32, u32::checked_add)
        .is_some()
    }

    /// Recomputes the contract outcome from the compact summary and recorded settings.
    pub fn outcome(
        &self,
        settings: &Settings,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if !self.judged {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let window = Duration::try_days(i64::from(settings.max_days_since_last_seen))?;
        let stale_excludable = self
            .oldest_onboarded_excludable_last_seen
            .is_some_and(|oldest| observed_at - oldest > window);
        let stale_unexcludable = self
            .oldest_onboarded_unexcludable_last_seen
            .is_some_and(|oldest| observed_at - oldest > window);
        let has_failing_unexcludable = self.failing_unexcludable > 0 || stale_unexcludable;
        let has_failing_excludable = self.failing_excludable > 0 || stale_excludable;
        let has_undecided = self.unknown_platform > 0 || self.undecided > 0;
        let has_in_scope = self.unknown_platform > 0
            || self.onboarded_excludable > 0
            || self.onboarded_unexcludable > 0
            || self.failing_excludable > 0
            || self.failing_unexcludable > 0
            || self.undecided > 0;
        Some(match &settings.excluded_device_names {
            None => {
                if has_failing_unexcludable {
                    ContractOutcome::Failed
                } else if has_failing_excludable || has_undecided || !has_in_scope {
                    ContractOutcome::InsufficientEvidence
                } else {
                    ContractOutcome::Passed
                }
            }
            Some(_) => {
                if has_failing_unexcludable || has_failing_excludable {
                    ContractOutcome::Failed
                } else if has_undecided || !has_in_scope {
                    ContractOutcome::InsufficientEvidence
                } else {
                    ContractOutcome::Passed
                }
            }
        })
    }
}

fn judge_machines(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<JudgedInputs>(judged.judged.clone())
        .ok()
        .filter(JudgedInputs::consistent)?;
    let exclusions_operator = matches!(
        judged
            .settings
            .get(EXCLUDED_DEVICE_NAMES.key)
            .map(|setting| &setting.state),
        Some(SettingState::Operator { .. })
    );
    if inputs.excluded > 0 && !exclusions_operator {
        return None;
    }
    let settings = Settings::from_test_settings(&judged.settings)?;
    inputs.outcome(&settings, judged.finished_at)
}

/// Deduplicates records by ID, keeping the last occurrence (matching cursor pagination updates).
fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
}

fn is_excludable_names(hostname: &Option<String>, serial_number: &Option<String>) -> bool {
    hostname.as_deref().and_then(normalize_hostname).is_some()
        || serial_number
            .as_deref()
            .and_then(normalize_serial)
            .is_some()
}

enum Preliminary<'a> {
    Matched(&'a Machine, MatchedBy),
    Ambiguous {
        machine_id: Option<String>,
        reason: String,
    },
    NoMatchKey,
    Unmatched,
}

fn evaluate_matched(
    device: &Device,
    machine: &Machine,
    matched_by: MatchedBy,
    settings: &Settings,
    observed_at: DateTime<Utc>,
) -> ComputerResult {
    let status_trimmed = machine
        .onboarding_status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let (standing, reason) = match status_trimmed {
        Some(status) if status.eq_ignore_ascii_case("onboarded") => match machine.last_seen {
            None => (
                Standing::LastSeenUnknown,
                "Matched Defender machine reports onboardingStatus Onboarded, but lastSeen is missing or unreadable."
                    .to_owned(),
            ),
            Some(last_seen) if crate::device_roster::is_future_contact(last_seen, observed_at) => (
                Standing::LastSeenUnknown,
                "Matched Defender machine reports onboardingStatus Onboarded, but lastSeen is in the future, so it does not say when the machine last reported."
                    .to_owned(),
            ),
            Some(last_seen) => {
                let window = Duration::days(i64::from(settings.max_days_since_last_seen));
                if observed_at - last_seen <= window {
                    (
                        Standing::Onboarded,
                        format!(
                            "Onboarded to Defender for Endpoint and reported within {} days.",
                            settings.max_days_since_last_seen
                        ),
                    )
                } else {
                    (
                        Standing::Stale,
                        format!(
                            "Onboarded to Defender for Endpoint, but lastSeen is older than the {}-day window.",
                            settings.max_days_since_last_seen
                        ),
                    )
                }
            }
        },
        Some(status)
            if status.eq_ignore_ascii_case("canbeonboarded")
                || status.eq_ignore_ascii_case("unsupported") =>
        {
            (
                Standing::NotOnboarded,
                format!("Defender machine reports onboardingStatus {status} instead of Onboarded."),
            )
        }
        Some(status) => (
            Standing::OnboardingUnknown,
            format!(
                "Defender machine reports onboardingStatus {status}, which cannot decide onboarding."
            ),
        ),
        None => (
            Standing::OnboardingUnknown,
            "Defender machine omits onboardingStatus, so onboarding is undecided.".to_owned(),
        ),
    };
    ComputerResult {
        device_id: device.id.clone(),
        name: device.hostname.clone(),
        serial_number: device.serial_number.clone(),
        entra_device_id: device.entra_device_id.clone(),
        platform: device.platform,
        matched_machine_id: Some(machine.id.clone()),
        matched_by: Some(matched_by),
        onboarding_status: machine.onboarding_status.clone(),
        health_status: machine.health_status.clone(),
        last_seen: machine.last_seen,
        standing,
        reason,
    }
}

/// Evaluates Microsoft Defender for Endpoint sensor coverage over `inputs` and `settings`.
pub fn assess(inputs: &Inputs, settings: &Settings) -> Assessment {
    let roster_source = inputs.roster.as_ref().map(|recorded| {
        if recorded.roster.complete {
            recorded.source_label()
        } else {
            recorded
                .incomplete_source_label()
                .unwrap_or_else(|| recorded.source_label())
        }
    });
    let roster_as_of = inputs.roster.as_ref().map(|recorded| recorded.roster.as_of);

    if let Some(error) = inputs.machines_error {
        let coverage = Coverage::interrupted(!inputs.machines.is_empty(), coverage_reason(error));
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            roster_source,
            roster_as_of,
            in_scope: 0,
            onboarded: 0,
            not_onboarded: 0,
            stale: 0,
            unmatched: 0,
            undecided: 0,
            excluded: 0,
            computers: Vec::new(),
            unmatched_computers: Vec::new(),
            unmatched_machines: Vec::new(),
        };
    }

    let Some(recorded) = inputs.roster.as_ref().filter(|item| item.roster.complete) else {
        let coverage = Coverage::interrupted(false, CoverageReason::SourceUnavailable);
        return Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            roster_source,
            roster_as_of,
            in_scope: 0,
            onboarded: 0,
            not_onboarded: 0,
            stale: 0,
            unmatched: 0,
            undecided: 0,
            excluded: 0,
            computers: Vec::new(),
            unmatched_computers: Vec::new(),
            unmatched_machines: Vec::new(),
        };
    };

    let machines = latest_by_id(&inputs.machines, |machine| &machine.id);
    let roster_devices = latest_by_id(&recorded.roster.devices, |device| &device.id);
    // Reserve every Entra device ID appearing anywhere on the roster (including excluded,
    // ambiguous, unknown-platform, and non-computer devices) so Pass 2 hostname fallback can
    // never steal a Defender machine belonging to another roster device.
    let roster_aads: BTreeSet<String> = roster_devices
        .iter()
        .filter_map(|device| {
            device
                .entra_device_id
                .as_deref()
                .and_then(normalize_entra_device_id)
        })
        .collect();

    let (excluded_hostnames, excluded_serials) = match &settings.excluded_device_names {
        Some(list) => (
            list.iter()
                .filter_map(|name| normalize_hostname(name))
                .collect::<BTreeSet<_>>(),
            list.iter()
                .filter_map(|name| normalize_serial(name))
                .collect::<BTreeSet<_>>(),
        ),
        None => (BTreeSet::new(), BTreeSet::new()),
    };

    let mut computers = Vec::new();
    let mut active_computers: Vec<&Device> = Vec::new();
    for device in roster_devices {
        if device.platform.is_non_computer() {
            computers.push(ComputerResult {
                device_id: device.id.clone(),
                name: device.hostname.clone(),
                serial_number: device.serial_number.clone(),
                entra_device_id: device.entra_device_id.clone(),
                platform: device.platform,
                matched_machine_id: None,
                matched_by: None,
                onboarding_status: None,
                health_status: None,
                last_seen: None,
                standing: Standing::OutOfScope,
                reason: "Mobile or browser-OS device out of scope for desktop EDR coverage."
                    .to_owned(),
            });
            continue;
        }
        if !device.platform.is_computer() {
            computers.push(ComputerResult {
                device_id: device.id.clone(),
                name: device.hostname.clone(),
                serial_number: device.serial_number.clone(),
                entra_device_id: device.entra_device_id.clone(),
                platform: device.platform,
                matched_machine_id: None,
                matched_by: None,
                onboarding_status: None,
                health_status: None,
                last_seen: None,
                standing: Standing::PlatformUnknown,
                reason: "Device platform is unmapped or missing, so scope is undecided.".to_owned(),
            });
            continue;
        }
        let excluded_by_host = device
            .hostname
            .as_deref()
            .and_then(normalize_hostname)
            .is_some_and(|host| excluded_hostnames.contains(&host));
        let excluded_by_serial = device
            .serial_number
            .as_deref()
            .and_then(normalize_serial)
            .is_some_and(|serial| excluded_serials.contains(&serial));
        if excluded_by_host || excluded_by_serial {
            computers.push(ComputerResult {
                device_id: device.id.clone(),
                name: device.hostname.clone(),
                serial_number: device.serial_number.clone(),
                entra_device_id: device.entra_device_id.clone(),
                platform: device.platform,
                matched_machine_id: None,
                matched_by: None,
                onboarding_status: None,
                health_status: None,
                last_seen: None,
                standing: Standing::Excluded,
                reason: "Excluded by operator setting excludedDeviceNames.".to_owned(),
            });
            continue;
        }
        active_computers.push(device);
    }

    let mut by_aad: BTreeMap<String, Vec<&Machine>> = BTreeMap::new();
    let mut by_host: BTreeMap<String, Vec<&Machine>> = BTreeMap::new();
    for machine in &machines {
        if let Some(aad) = machine
            .aad_device_id
            .as_deref()
            .and_then(normalize_entra_device_id)
        {
            by_aad.entry(aad).or_default().push(machine);
        }
        if let Some(host) = machine
            .computer_dns_name
            .as_deref()
            .and_then(normalize_hostname)
        {
            by_host.entry(host).or_default().push(machine);
        }
    }

    // Reserve every Defender machine whose Entra device ID belongs to any roster device
    // (including excluded, ambiguous, unknown-platform, and non-computer devices) before Pass 2
    // hostname fallback runs.
    let mut claimed_by_aad: BTreeSet<&str> = BTreeSet::new();
    for aad in &roster_aads {
        if let Some(candidates) = by_aad.get(aad) {
            for machine in candidates {
                claimed_by_aad.insert(machine.id.as_str());
            }
        }
    }

    // Pass 1: primary exact match on Microsoft Entra device ID (`aadDeviceId`).
    let mut preliminary: Vec<Option<Preliminary<'_>>> = Vec::with_capacity(active_computers.len());
    for device in &active_computers {
        let matched = device
            .entra_device_id
            .as_deref()
            .and_then(normalize_entra_device_id)
            .and_then(|aad| {
                by_aad.get(&aad).map(|candidates| {
                    if candidates.len() == 1 {
                        Preliminary::Matched(candidates[0], MatchedBy::EntraDeviceId)
                    } else {
                        Preliminary::Ambiguous {
                            machine_id: None,
                            reason: format!(
                                "Multiple Defender machines ({}) share the same Entra device ID.",
                                candidates.len()
                            ),
                        }
                    }
                })
            });
        preliminary.push(matched);
    }

    // Pass 2: exact fallback match on normalized hostname (`computerDnsName`) without fuzzy
    // short-name vs FQDN matching, refusing machines with a conflicting Entra device ID or
    // already reserved by any roster device's Entra device ID.
    for (index, device) in active_computers.iter().enumerate() {
        if preliminary[index].is_some() {
            continue;
        }
        let device_aad = device
            .entra_device_id
            .as_deref()
            .and_then(normalize_entra_device_id);
        let device_host = device.hostname.as_deref().and_then(normalize_hostname);
        let resolved = match device_host {
            Some(host) => {
                let candidates: Vec<&Machine> = by_host
                    .get(&host)
                    .into_iter()
                    .flat_map(|list| list.iter().copied())
                    .filter(|machine| {
                        if claimed_by_aad.contains(machine.id.as_str()) {
                            return false;
                        }
                        if let Some(device_aad) = &device_aad
                            && let Some(machine_aad) = machine
                                .aad_device_id
                                .as_deref()
                                .and_then(normalize_entra_device_id)
                            && machine_aad != *device_aad
                        {
                            return false;
                        }
                        true
                    })
                    .collect();
                match candidates.len() {
                    0 => Preliminary::Unmatched,
                    1 => Preliminary::Matched(candidates[0], MatchedBy::Hostname),
                    count => Preliminary::Ambiguous {
                        machine_id: None,
                        reason: format!(
                            "Multiple Defender machines ({count}) share hostname {host}."
                        ),
                    },
                }
            }
            None if device_aad.is_none() => Preliminary::NoMatchKey,
            None => Preliminary::Unmatched,
        };
        preliminary[index] = Some(resolved);
    }

    // Pass 3: cross-computer collision detection. Two computers resolving to the same Defender
    // machine ID are both marked ambiguous rather than guessing.
    let mut claims_per_machine: BTreeMap<&str, usize> = BTreeMap::new();
    for item in preliminary.iter().flatten() {
        if let Preliminary::Matched(machine, _) = item {
            *claims_per_machine.entry(machine.id.as_str()).or_default() += 1;
        }
    }
    for slot in &mut preliminary {
        if let Some(Preliminary::Matched(machine, _)) = slot
            && claims_per_machine
                .get(machine.id.as_str())
                .copied()
                .unwrap_or(0)
                > 1
        {
            let machine_id = machine.id.clone();
            *slot = Some(Preliminary::Ambiguous {
                machine_id: Some(machine_id.clone()),
                reason: format!(
                    "Multiple roster computers matched the same Defender machine {machine_id}."
                ),
            });
        }
    }

    let mut matched_machine_ids: BTreeSet<&str> = BTreeSet::new();
    let mut unmatched_computers = Vec::new();
    for (device, resolved) in active_computers.into_iter().zip(preliminary) {
        let resolved = resolved.unwrap_or(Preliminary::Unmatched);
        match resolved {
            Preliminary::Matched(machine, matched_by) => {
                matched_machine_ids.insert(machine.id.as_str());
                computers.push(evaluate_matched(
                    device,
                    machine,
                    matched_by,
                    settings,
                    inputs.observed_at,
                ));
            }
            Preliminary::Ambiguous { machine_id, reason } => {
                computers.push(ComputerResult {
                    device_id: device.id.clone(),
                    name: device.hostname.clone(),
                    serial_number: device.serial_number.clone(),
                    entra_device_id: device.entra_device_id.clone(),
                    platform: device.platform,
                    matched_machine_id: machine_id,
                    matched_by: None,
                    onboarding_status: None,
                    health_status: None,
                    last_seen: None,
                    standing: Standing::Ambiguous,
                    reason,
                });
            }
            Preliminary::NoMatchKey => {
                computers.push(ComputerResult {
                    device_id: device.id.clone(),
                    name: device.hostname.clone(),
                    serial_number: device.serial_number.clone(),
                    entra_device_id: device.entra_device_id.clone(),
                    platform: device.platform,
                    matched_machine_id: None,
                    matched_by: None,
                    onboarding_status: None,
                    health_status: None,
                    last_seen: None,
                    standing: Standing::NoMatchKey,
                    reason: "Device roster entry carries neither an Entra device ID nor a hostname, so Defender cannot match it."
                        .to_owned(),
                });
            }
            Preliminary::Unmatched => {
                unmatched_computers.push(UnmatchedComputer {
                    device_id: device.id.clone(),
                    name: device.hostname.clone(),
                    serial_number: device.serial_number.clone(),
                    entra_device_id: device.entra_device_id.clone(),
                    platform: device.platform,
                });
                computers.push(ComputerResult {
                    device_id: device.id.clone(),
                    name: device.hostname.clone(),
                    serial_number: device.serial_number.clone(),
                    entra_device_id: device.entra_device_id.clone(),
                    platform: device.platform,
                    matched_machine_id: None,
                    matched_by: None,
                    onboarding_status: None,
                    health_status: None,
                    last_seen: None,
                    standing: Standing::Unmatched,
                    reason: "No matching machine returned by Microsoft Defender for Endpoint (not onboarded or outside tenant retention)."
                        .to_owned(),
                });
            }
        }
    }

    computers.sort_by(|a, b| {
        (&a.name, &a.serial_number, &a.device_id).cmp(&(&b.name, &b.serial_number, &b.device_id))
    });
    unmatched_computers.sort_by(|a, b| {
        (&a.name, &a.serial_number, &a.device_id).cmp(&(&b.name, &b.serial_number, &b.device_id))
    });
    let mut unmatched_machines: Vec<UnmatchedMachine> = machines
        .into_iter()
        .filter(|machine| !matched_machine_ids.contains(machine.id.as_str()))
        .map(|machine| UnmatchedMachine {
            machine_id: machine.id.clone(),
            computer_dns_name: machine.computer_dns_name.clone(),
            aad_device_id: machine.aad_device_id.clone(),
            os_platform: machine.os_platform.clone(),
            onboarding_status: machine.onboarding_status.clone(),
            health_status: machine.health_status.clone(),
            last_seen: machine.last_seen,
        })
        .collect();
    unmatched_machines.sort_by(|a, b| {
        (&a.computer_dns_name, &a.machine_id).cmp(&(&b.computer_dns_name, &b.machine_id))
    });

    let count = |pred: fn(Standing) -> bool| -> u32 {
        computers
            .iter()
            .filter(|computer| pred(computer.standing))
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    };
    let onboarded = count(|standing| standing == Standing::Onboarded);
    let not_onboarded = count(|standing| standing == Standing::NotOnboarded);
    let stale = count(|standing| standing == Standing::Stale);
    let unmatched = count(|standing| standing == Standing::Unmatched);
    let undecided = count(Standing::is_undecided);
    let excluded = count(|standing| standing == Standing::Excluded);
    let in_scope = onboarded
        .saturating_add(not_onboarded)
        .saturating_add(stale)
        .saturating_add(unmatched)
        .saturating_add(undecided);

    let has_failing_unexcludable = computers.iter().any(|computer| {
        computer.standing.is_failing()
            && !is_excludable_names(&computer.name, &computer.serial_number)
    });
    let has_failing_excludable = computers.iter().any(|computer| {
        computer.standing.is_failing()
            && is_excludable_names(&computer.name, &computer.serial_number)
    });

    let mut missing_parameters = Vec::new();
    let outcome = match &settings.excluded_device_names {
        None => {
            if has_failing_unexcludable {
                Outcome::Failed
            } else if has_failing_excludable {
                missing_parameters.push(EXCLUDED_DEVICE_NAMES_PARAMETER_NAME.to_owned());
                Outcome::InsufficientEvidence
            } else if undecided > 0 || in_scope == 0 {
                Outcome::InsufficientEvidence
            } else {
                Outcome::Passed
            }
        }
        Some(_) => {
            if has_failing_unexcludable || has_failing_excludable {
                Outcome::Failed
            } else if undecided > 0 || in_scope == 0 {
                Outcome::InsufficientEvidence
            } else {
                Outcome::Passed
            }
        }
    };

    let mut coverage = Coverage::complete();
    if outcome == Outcome::InsufficientEvidence && !missing_parameters.is_empty() {
        coverage = coverage.and(true, CoverageReason::SettingNotSet);
    }

    Assessment {
        outcome,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        roster_source,
        roster_as_of,
        in_scope,
        onboarded,
        not_onboarded,
        stale,
        unmatched,
        undecided,
        excluded,
        computers,
        unmatched_computers,
        unmatched_machines,
    }
}

/// The stored receipt of one Defender run, holding full inputs and assessments for offline replay
/// across `sensor-coverage@1` and all five extended checks. Extended sub-receipts default to
/// `None` so legacy single-rule receipts stored in PostgreSQL deserialize and replay cleanly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub rule_version: String,
    pub settings: Settings,
    pub inputs: Inputs,
    pub assessment: Assessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts_triaged: Option<super::alerts_triaged::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_discovery: Option<super::asset_discovery::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incidents_handled: Option<super::incidents_handled::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edr_telemetry: Option<super::edr_telemetry::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuln_freshness: Option<super::vuln_freshness::Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hunting_permission_granted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph_failure: Option<Failure>,
}

impl Receipt {
    pub fn new(inputs: Inputs, settings: Settings) -> Self {
        let assessment = assess(&inputs, &settings);
        Self {
            rule_version: RULE_VERSION.to_owned(),
            settings,
            inputs,
            assessment,
            alerts_triaged: None,
            asset_discovery: None,
            incidents_handled: None,
            edr_telemetry: None,
            vuln_freshness: None,
            hunting_permission_granted: None,
            graph_failure: None,
        }
    }

    /// Replays the receipt offline under `settings` without network or database access.
    pub fn replay(&self, settings: &Settings) -> Assessment {
        assess(&self.inputs, settings)
    }

    /// Replays the receipt offline only when `rule_version` matches a version known to this release.
    pub fn replay_versioned(&self, settings: &Settings) -> Option<Assessment> {
        (self.rule_version == RULE_VERSION).then(|| self.replay(settings))
    }
}

/// Every shipped Microsoft Defender for Endpoint rule identity (sensor coverage + IAN-518..522).
pub const ALL_RULES: [RuleIdentity; 6] = [
    RULE,
    super::alerts_triaged::RULE,
    super::asset_discovery::RULE,
    super::incidents_handled::RULE,
    super::edr_telemetry::RULE,
    super::vuln_freshness::RULE,
];

/// Every shipped Microsoft Defender for Endpoint catalog entry.
pub const ALL_CATALOG: [CatalogRule; 6] = [
    CATALOG,
    super::alerts_triaged::CATALOG,
    super::asset_discovery::CATALOG,
    super::incidents_handled::CATALOG,
    super::edr_telemetry::CATALOG,
    super::vuln_freshness::CATALOG,
];

/// Every shipped Microsoft Defender for Endpoint rule parameter list.
pub const ALL_PARAMETERS: [RuleParameters; 6] = [
    PARAMETERS,
    super::alerts_triaged::PARAMETERS,
    super::asset_discovery::PARAMETERS,
    super::incidents_handled::PARAMETERS,
    super::edr_telemetry::PARAMETERS,
    super::vuln_freshness::PARAMETERS,
];

/// Every shipped Microsoft Defender for Endpoint portable replay judge.
pub const ALL_JUDGES: [Judge; 6] = [
    JUDGE,
    super::alerts_triaged::JUDGE,
    super::asset_discovery::JUDGE,
    super::incidents_handled::JUDGE,
    super::edr_telemetry::JUDGE,
    super::vuln_freshness::JUDGE,
];

pub(crate) fn rebuilt_coverage_parts(state: CoverageState, reasons: &[CoverageReason]) -> Coverage {
    if state == CoverageState::Complete {
        return Coverage::complete();
    }
    crate::connector_contract::rebuilt_coverage(state, reasons)
}

fn rebuilt_coverage(assessment: &Assessment) -> Coverage {
    rebuilt_coverage_parts(assessment.coverage, &assessment.coverage_reasons)
}

/// Keeps the largest prefix of `item_count` observations whose portable export fits within
/// `portable::MAX_BYTES` (64 KiB).
pub(crate) fn fit_check_result(
    workspace: &str,
    item_count: usize,
    build: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = build(item_count);
    if item_count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, item_count);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &build(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    build(fitting)
}

/// Strips control characters, trims, and collapses internal whitespace for structured labels.
pub(crate) fn sanitize_text(raw: &str) -> String {
    raw.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Classification of a Microsoft Graph `security.serviceSource` enum string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceSourceClass {
    Mde,
    NonMde,
    Unknown,
}

/// Complete allowlist of Microsoft Learn documented non-MDE `security.serviceSource` members
/// (`https://learn.microsoft.com/en-us/graph/api/resources/enums-security?view=graph-rest-1.0`).
pub(crate) const KNOWN_NON_MDE_SERVICE_SOURCES: [&str; 11] = [
    "microsoftDefenderForIdentity",
    "microsoftDefenderForCloudApps",
    "microsoftDefenderForOffice365",
    "microsoft365Defender",
    "azureAdIdentityProtection",
    "microsoftAppGovernance",
    "dataLossPrevention",
    "microsoftDefenderForCloud",
    "microsoftSentinel",
    "microsoftThreatIntelligence",
    "microsoftSecurityForAI",
];

/// Classifies a Microsoft Graph `security.serviceSource` value against the documented non-MDE
/// allowlist. Under `Prefer: include-unknown-enum-members`, any missing, blank, or unrecognized
/// string fails closed as [`ServiceSourceClass::Unknown`].
pub(crate) fn classify_service_source(raw: Option<&str>) -> ServiceSourceClass {
    let Some(raw) = raw else {
        return ServiceSourceClass::Unknown;
    };
    let cleaned = sanitize_text(raw);
    if cleaned.is_empty() {
        return ServiceSourceClass::Unknown;
    }
    if cleaned.eq_ignore_ascii_case("microsoftDefenderForEndpoint") {
        ServiceSourceClass::Mde
    } else if KNOWN_NON_MDE_SERVICE_SOURCES
        .iter()
        .any(|known| cleaned.eq_ignore_ascii_case(known))
    {
        ServiceSourceClass::NonMde
    } else {
        ServiceSourceClass::Unknown
    }
}

/// Whether `timestamp` lies strictly after `observed_at` (corrupt future timestamp).
pub(crate) fn is_future_timestamp(timestamp: DateTime<Utc>, observed_at: DateTime<Utc>) -> bool {
    timestamp > observed_at
}

fn blocking_setting_keys(missing_parameters: &[String]) -> Vec<&'static str> {
    missing_parameters
        .iter()
        .filter_map(|parameter| match parameter.as_str() {
            MAX_DAYS_PARAMETER_NAME => Some(MAX_DAYS_SINCE_LAST_SEEN.key),
            EXCLUDED_DEVICE_NAMES_PARAMETER_NAME => Some(EXCLUDED_DEVICE_NAMES.key),
            _ => None,
        })
        .collect()
}

pub(crate) fn when(value: Option<DateTime<Utc>>) -> String {
    format_when(value, "never")
}

fn summary_detail(inputs: &Inputs, assessment: &Assessment) -> String {
    if let Some(error) = inputs.machines_error {
        let message = match error {
            SourceError::Authentication => {
                "Microsoft Defender for Endpoint token acquisition failed because the app registration credentials were unreadable, not an RSA key, or refused by Entra ID."
            }
            SourceError::ConsentMissing => {
                "Microsoft Entra ID refused token issuance because admin consent is missing for application permission Machine.Read.All."
            }
            SourceError::Unauthorized => {
                "Microsoft Defender for Endpoint rejected the bearer token (HTTP 401 Unauthorized)."
            }
            SourceError::PermissionDenied => {
                "Microsoft Defender for Endpoint refused GET /api/machines (HTTP 403): grant WindowsDefenderATP application permission Machine.Read.All with admin consent."
            }
            SourceError::WrongAudience => {
                "Microsoft Defender for Endpoint rejected the token audience: request client-credentials tokens with scope https://api.securitycenter.microsoft.com/.default and application permission Machine.Read.All."
            }
            SourceError::NoMachinesInRetention => {
                "GET /api/machines returned HTTP 404 (no machines reported within the tenant retention period); treated as an empty listing and insufficient evidence, never a pass."
            }
            SourceError::OutOfLicence => {
                "Microsoft Defender for Endpoint reported the tenant lacks the required licence or provisioning."
            }
            SourceError::EndpointNotFound => {
                "The requested Microsoft Defender for Endpoint API endpoint returned HTTP 404."
            }
            SourceError::RateLimited => {
                "Microsoft Defender for Endpoint throttled requests (HTTP 429) beyond the retry budget."
            }
            SourceError::PaginationGap => {
                "Microsoft Defender for Endpoint machine listing stopped mid-pagination or returned an invalid @odata.nextLink."
            }
            SourceError::Unavailable => {
                "Microsoft Defender for Endpoint or the Entra token endpoint was unavailable."
            }
            SourceError::InvalidResponse => {
                "Microsoft Defender for Endpoint returned an unreadable machines response."
            }
            SourceError::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON
            }
        };
        return message.to_owned();
    }
    let Some(recorded) = &inputs.roster else {
        return "No device connector has recorded a device roster for this workspace yet, so endpoint coverage is undecided."
            .to_owned();
    };
    if !recorded.roster.complete {
        return format!(
            "{}, so endpoint coverage is undecided.",
            recorded.shortfall()
        );
    }
    format!(
        "{} of {} computers in scope are onboarded and reporting; {} not onboarded, {} stale, {} unmatched, {} undecided, {} excluded.",
        assessment.onboarded,
        assessment.in_scope,
        assessment.not_onboarded,
        assessment.stale,
        assessment.unmatched,
        assessment.undecided,
        assessment.excluded,
    )
}

fn computer_observation(computer: &ComputerResult, observed_at: DateTime<Utc>) -> Observation {
    let label = computer
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let trimmed = computer.device_id.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .unwrap_or("Unnamed computer");
    let matched_by = match computer.matched_by {
        Some(MatchedBy::EntraDeviceId) => "aadDeviceId",
        Some(MatchedBy::Hostname) => "computerDnsName",
        None => "none",
    };
    Observation {
        key: format!("computer-{}", computer.device_id),
        label: format!("Computer {label}"),
        detail: format!(
            "Device {}; serial {}; Entra device ID {}; matched machine {} (by {matched_by}); onboardingStatus {}; healthStatus {}; lastSeen {}. {}",
            computer.device_id,
            computer.serial_number.as_deref().unwrap_or("none"),
            computer.entra_device_id.as_deref().unwrap_or("none"),
            computer.matched_machine_id.as_deref().unwrap_or("none"),
            computer.onboarding_status.as_deref().unwrap_or("unknown"),
            computer.health_status.as_deref().unwrap_or("unknown"),
            format_when(computer.last_seen, "never"),
            computer.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at,
    }
}

/// Builds the connector-contract [`CheckResult`] for one run, attaching `.with_judged(...)` and
/// `.with_settings(...)` on EVERY run (including errors, HTTP 404, and missing/incomplete rosters)
/// and trimming per-computer observations via binary search so the portable export stays within
/// `portable::MAX_BYTES` (64 KiB).
pub fn result(
    workspace: &str,
    tenant_id: &str,
    inputs: &Inputs,
    assessment: &Assessment,
    test_settings: &TestSettings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let started_at = started_at.min(finished_at);
    let mut facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Defender sensor coverage".to_owned(),
        detail: summary_detail(inputs, assessment),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];

    let unique_permissions: BTreeSet<&str> = inputs
        .missing_permissions
        .iter()
        .map(String::as_str)
        .filter(|permission| !permission.is_empty())
        .collect();
    for permission in unique_permissions {
        let detail = if inputs.machines_error == Some(SourceError::WrongAudience) {
            format!(
                "Token audience mismatch: request tokens for scope https://api.securitycenter.microsoft.com/.default with WindowsDefenderATP application permission {permission} and admin consent."
            )
        } else {
            format!(
                "Grant the Entra app registration WindowsDefenderATP application permission {permission} with admin consent."
            )
        };
        facts.push(Observation {
            key: format!("permission-{permission}"),
            label: "Permission missing".to_owned(),
            detail,
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    for parameter in &assessment.missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{parameter}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {parameter} is not set on this test's Settings page, and failing excludable computers await it. Set the excluded devices or confirm none."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }

    if inputs.machines_error.is_none()
        && inputs
            .roster
            .as_ref()
            .is_some_and(|recorded| recorded.roster.complete)
        && !assessment.unmatched_machines.is_empty()
    {
        facts.push(Observation {
            key: "unmatched-machines".to_owned(),
            label: "Unmatched Defender machines".to_owned(),
            detail: format!(
                "{} Defender machine(s) did not uniquely match a managed computer on the device roster; the run's receipt lists each of them.",
                assessment.unmatched_machines.len()
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }

    let judged = serde_json::to_value(JudgedInputs::of(inputs, assessment)).unwrap_or_default();
    let mut listed: Vec<&ComputerResult> = assessment
        .computers
        .iter()
        .filter(|computer| computer.standing != Standing::OutOfScope)
        .collect();
    listed.sort_by_key(|computer| match computer.standing {
        Standing::NotOnboarded | Standing::Stale | Standing::Unmatched => 0,
        Standing::OnboardingUnknown
        | Standing::LastSeenUnknown
        | Standing::Ambiguous
        | Standing::NoMatchKey
        | Standing::PlatformUnknown => 1,
        Standing::Onboarded => 2,
        Standing::Excluded | Standing::OutOfScope => 3,
    });

    let target = Target {
        id: tenant_id.to_owned(),
        name: format!("Microsoft Defender for Endpoint ({tenant_id})"),
    };
    let description = format!(
        "Microsoft Defender for Endpoint sensor onboarding and reporting across {} computers in scope.",
        assessment.in_scope
    );

    let blocking_settings = blocking_setting_keys(&assessment.missing_parameters);
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|computer| computer_observation(computer, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "computers-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more computers are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec!["device_roster".to_owned(), "machines".to_owned()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment),
            },
            assessment.outcome.contract(),
            observations,
            description.clone(),
        )
        .with_judged(judged.clone())
        .with_settings(test_settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let result = fit_check_result(workspace, listed.len(), keeping);
    name_failures(
        workspace,
        result,
        assessment.missing_parameters.is_empty() && assessment.undecided == 0,
        assessment
            .computers
            .iter()
            .filter(|c| c.standing.is_failing())
            .map(|c| {
                let resource = if c.standing == Standing::Unmatched {
                    roster_device(inputs.roster.as_ref(), &c.device_id)
                } else {
                    (
                        "machine",
                        c.matched_machine_id.as_deref().unwrap_or_default(),
                    )
                };
                (resource, c.name.as_deref())
            }),
    )
}

/// Each failure is matched by its kind and ID and named as the evidence names it.
/// Attach only a complete set, without displacing any of the existing portable evidence.
pub(super) fn name_failures<'a>(
    workspace: &str,
    result: CheckResult,
    decided: bool,
    failures: impl Iterator<Item = ((&'a str, &'a str), Option<&'a str>)>,
) -> CheckResult {
    use crate::connector_contract::FailingResource;
    if !decided
        || result.outcome() != ContractOutcome::Failed
        || result.collection().coverage.state() != CoverageState::Complete
    {
        return result;
    }
    let resources = failures
        .map(|((kind, id), name)| {
            (!id.is_empty()
                && id.len() <= 256
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)))
            .then(|| FailingResource::named_or_id(format!("{kind}/{id}"), name, id))
        })
        .collect();
    portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
}

/// A merged roster already prefixes each device ID with its provider.
pub(super) fn roster_device<'a>(
    recorded: Option<&Recorded>,
    id: &'a str,
) -> (&'static str, &'a str) {
    match recorded {
        Some(roster) if roster.providers.is_empty() => (roster.provider.as_str(), id),
        Some(roster) => roster
            .providers
            .iter()
            .find_map(|provider| {
                let kind = provider.as_str();
                id.strip_prefix(kind)?
                    .strip_prefix(':')
                    .map(|raw| (kind, raw))
            })
            .unwrap_or(("roster-device", "")),
        None => ("roster-device", ""),
    }
}
