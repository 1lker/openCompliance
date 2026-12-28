//! Jamf Pro critical checks (`jamf-pro.filevault-enabled` and `jamf-pro.antimalware-installed`),
//! implemented as pure functions of what one run observed. A stored receipt carries every
//! computer observation (with no recovery keys, tokens, or secrets) and replays offline to the
//! exact same outcome. Each recorded check also carries its operator settings and compact judged
//! inputs so portable connector-check export replays offline and rejects tampering.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::device_roster;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::client::{INVENTORY_PATH, MIN_JAMF_PRO_VERSION, TOKEN_PATH};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        checked_count, format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// The single read-only Jamf Pro API role privilege required by both critical tests.
pub const READ_COMPUTERS_PRIVILEGE: &str = "Read Computers";

/// Every Jamf Pro API privilege requested by the shipped critical tests; read-only only.
pub(crate) const PRIVILEGES: [&str; 1] = [READ_COMPUTERS_PRIVILEGE];

pub const FILEVAULT_RULE_VERSION: &str = "jamf-pro.filevault-enabled@1";
pub(crate) const ANTIMALWARE_RULE_VERSION: &str = "jamf-pro.antimalware-installed@1";

pub const FILEVAULT_RULE: RuleIdentity = RuleIdentity {
    id: "jamf-pro.filevault-enabled",
    version: FILEVAULT_RULE_VERSION,
    provider: Provider::JamfPro,
    permissions: &PRIVILEGES,
    check_prefix: "jamf-pro-filevault",
    record_addressed: true,
    title: "FileVault enabled on managed Macs",
    statement: "Every managed Mac in Jamf Pro outside the operator's excluded computer groups must report FileVault turned on (ENCRYPTED) for its boot volume, with an inventory report no older than the operator's window.",
};

pub const ANTIMALWARE_RULE: RuleIdentity = RuleIdentity {
    id: "jamf-pro.antimalware-installed",
    version: ANTIMALWARE_RULE_VERSION,
    provider: Provider::JamfPro,
    permissions: &PRIVILEGES,
    check_prefix: "jamf-pro-antimalware",
    record_addressed: true,
    title: "Approved anti-malware or EDR installed on managed Macs",
    statement: "Every managed Mac in Jamf Pro outside the operator's excluded computer groups must list at least one of the operator's approved anti-malware or EDR applications in its inventory, with an inventory report no older than the operator's window. This check shows installation presence only, not that the agent is running.",
};

pub const RULES: [RuleIdentity; 2] = [FILEVAULT_RULE, ANTIMALWARE_RULE];

pub const FILEVAULT_CATALOG: CatalogRule = CatalogRule {
    rule: FILEVAULT_RULE,
    resource_scope: "Managed computers (`remoteManagement.managed = true`) of one Jamf Pro server, excluding members of the operator's excluded computer groups.",
    how_to_fix: "Deploy a FileVault configuration profile (Security & Privacy / FileVault payload) with key escrow to every managed Mac and confirm encryption completes. Where a device's last contact is dated in the future, check the clocks of the Jamf Pro server and of the server that runs Open Compliance, and let the device report again. When evidence is insufficient, grant the API role the Read Computers privilege, set the Inventory report age window in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: FILEVAULT_RULE_VERSION,
        checks: "Reads DISK_ENCRYPTION.bootPartitionEncryptionDetails.partitionFileVault2State, GENERAL.remoteManagement.managed, GENERAL.reportDate, and GROUP_MEMBERSHIPS from GET /api/v4/computers-inventory for every computer in the Jamf Pro server. Never reads recovery keys.",
        passes_when: "At least one managed Mac is in scope, every page up to totalCount was read in full, every in-scope computer has an inventory report within the operator's window, and every in-scope computer reports partitionFileVault2State = ENCRYPTED.",
        fails_when: "Any in-scope computer with a recent inventory report reports UNENCRYPTED, DECRYPTED, DECRYPTING, DECRYPTING_PAUSED, or INELIGIBLE.",
        insufficient_when: "The API client lacks Read Computers, credentials or token were refused, a page failed or totalCount was not reached, the inventory report age window is not set, no managed Mac is in scope, a computer's inventory report is missing, older than the window, or dated in the future, or a computer reports UNKNOWN, ENCRYPTING, ENCRYPTING_PAUSED, OPTIMIZING, RESTART_NEEDED, or no FileVault state.",
        ..RuleVersion::BASE
    }],
};

pub const ANTIMALWARE_CATALOG: CatalogRule = CatalogRule {
    rule: ANTIMALWARE_RULE,
    resource_scope: "Managed computers (`remoteManagement.managed = true`) of one Jamf Pro server, excluding members of the operator's excluded computer groups.",
    how_to_fix: "Deploy the organization's approved anti-malware or EDR application to every managed Mac and confirm it appears in Jamf Pro inventory. Where a device's last contact is dated in the future, check the clocks of the Jamf Pro server and of the server that runs Open Compliance, and let the device report again. When evidence is insufficient, grant the API role the Read Computers privilege, set the Inventory report age window and Approved anti-malware applications in this test's Settings section, and run the check again.",
    versions: &[RuleVersion {
        version: ANTIMALWARE_RULE_VERSION,
        checks: "Reads APPLICATIONS (name, bundleId, version), GENERAL.remoteManagement.managed, GENERAL.reportDate, and GROUP_MEMBERSHIPS from GET /api/v4/computers-inventory for every computer in the Jamf Pro server, checking whether at least one approved application is installed. Verifies presence only; prefer an EDR connector's sensor coverage test when connected.",
        passes_when: "At least one managed Mac is in scope, every page up to totalCount was read in full, every in-scope computer has an inventory report within the operator's window, and every in-scope computer lists at least one approved anti-malware or EDR application by name or bundle identifier.",
        fails_when: "Any in-scope computer with a recent inventory report lists none of the operator's approved anti-malware or EDR applications.",
        insufficient_when: "The API client lacks Read Computers, credentials or token were refused, a page failed or totalCount was not reached, the inventory report age window or approved anti-malware applications list is unset or empty, no managed Mac is in scope, a computer's inventory report is missing, older than the window, or dated in the future, or the APPLICATIONS section is missing.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 2] = [FILEVAULT_CATALOG, ANTIMALWARE_CATALOG];

pub(crate) const SOURCE: &str = "Jamf Pro API v4 computers-inventory";
pub(crate) const COLLECTOR_VERSION: &str = "jamf-pro-collector@1";

/// Research parameter names reported when a required setting is unset.
pub(crate) const INVENTORY_WINDOW_PARAMETER: &str = "maxDaysSinceInventoryReport";
pub(crate) const APPROVED_APPS_PARAMETER: &str = "approvedAntimalwareApplications";

/// Maximum length of a single Jamf Pro computer group ID in operator settings.
const MAX_GROUP_ID_LENGTH: usize = 64;
/// Maximum length of an approved application name or bundle identifier in operator settings.
const MAX_APP_IDENTIFIER_LENGTH: usize = 256;

fn valid_group_id(name: &str) -> bool {
    (1..=MAX_GROUP_ID_LENGTH).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_app_identifier(name: &str) -> bool {
    (1..=MAX_APP_IDENTIFIER_LENGTH).contains(&name.len()) && !name.chars().any(char::is_control)
}

/// Computer groups excluded from scope (for example lab or loaner Macs). Organization-specific,
/// so no default is stated; unset means no exclusions.
pub const EXCLUDED_COMPUTER_GROUP_IDS: Parameter = Parameter {
    key: "excluded_computer_group_ids",
    label: "Excluded computer groups",
    description: "Jamf Pro computer group IDs whose members are left out of scope, such as lab or loaner Macs.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_group_id,
    name_hint: "Jamf Pro computer group ID (for example 12)",
    ignore_case: false,
};

/// Maximum age of `general.reportDate` before a computer's state is treated as undecided.
/// No default is stated by Jamf Pro or the connector research, so it starts unset.
pub const MAX_DAYS_SINCE_INVENTORY_REPORT: Parameter = Parameter {
    key: "max_days_since_inventory_report",
    label: "Inventory report age window",
    description: "The most whole days since a computer's last Jamf Pro inventory report (general.reportDate) before its state is treated as undecided.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Approved anti-malware or EDR application names or bundle identifiers. Organization-specific,
/// so no default is stated; compared case-insensitively.
pub const APPROVED_ANTIMALWARE_APPLICATIONS: Parameter = Parameter {
    key: "approved_antimalware_applications",
    label: "Approved anti-malware applications",
    description: "Application names or bundle identifiers accepted as anti-malware or EDR on a managed Mac (matched case-insensitively against APPLICATIONS name or bundleId).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_app_identifier,
    name_hint: "Application name or bundle identifier (for example Falcon.app or com.crowdstrike.falcon.App)",
    ignore_case: true,
};

pub const FILEVAULT_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: FILEVAULT_RULE.id,
    parameters: &[EXCLUDED_COMPUTER_GROUP_IDS, MAX_DAYS_SINCE_INVENTORY_REPORT],
};

pub const ANTIMALWARE_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: ANTIMALWARE_RULE.id,
    parameters: &[
        EXCLUDED_COMPUTER_GROUP_IDS,
        MAX_DAYS_SINCE_INVENTORY_REPORT,
        APPROVED_ANTIMALWARE_APPLICATIONS,
    ],
};

pub const PARAMETERS: [RuleParameters; 2] = [FILEVAULT_PARAMETERS, ANTIMALWARE_PARAMETERS];

pub const FILEVAULT_JUDGE: Judge = Judge {
    rule_id: FILEVAULT_RULE.id,
    rule_version: FILEVAULT_RULE.version,
    judge: judge_filevault,
};

pub const ANTIMALWARE_JUDGE: Judge = Judge {
    rule_id: ANTIMALWARE_RULE.id,
    rule_version: ANTIMALWARE_RULE.version,
    judge: judge_antimalware,
};

pub const JUDGES: [Judge; 2] = [FILEVAULT_JUDGE, ANTIMALWARE_JUDGE];

/// Why a Jamf Pro inventory listing did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JamfProSourceError)]
pub enum SourceError {
    /// The local client secret file on the server could not be read, is empty, or holds an
    /// invalid secret. Jamf Pro was not contacted.
    SecretUnreadable,
    /// Jamf Pro rejected the API client credentials or bearer token (HTTP 400 or 401 on token
    /// exchange per RFC 6749 §5.2 and Jamf's `postoauthtoken` reference, or persistent HTTP 401 on
    /// inventory). Distinct from a missing API role privilege.
    Authentication,
    /// Jamf Pro returned HTTP 403 because the API role lacks the `Read Computers` privilege.
    PrivilegeDenied,
    /// Jamf Pro returned HTTP 404 on `/api/v1/oauth/token` or `/api/v4/computers-inventory`: the
    /// server is below Jamf Pro 11.30.0 or the configured URL does not serve the Jamf Pro API.
    UnsupportedVersion,
    /// Jamf Pro returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or `totalCount` was not reached.
    PaginationGap,
    /// Jamf Pro was unreachable, timed out, or returned a 5xx or unexpected non-auth status.
    Unavailable,
    /// Jamf Pro returned a malformed or inconsistent payload.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PrivilegeDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::UnsupportedVersion
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

/// Normalized operator parameters for `jamf-pro.filevault-enabled`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProFileVaultParameters)]
pub struct FileVaultParameters {
    pub excluded_computer_group_ids: Vec<String>,
    #[schema(required = true)]
    pub max_days_since_inventory_report: Option<u32>,
}

impl FileVaultParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let excluded_computer_group_ids = normalize_group_ids(
            settings
                .names(EXCLUDED_COMPUTER_GROUP_IDS.key)
                .unwrap_or_default(),
        );
        let max_days_since_inventory_report = settings
            .days(MAX_DAYS_SINCE_INVENTORY_REPORT.key)
            .map(u32::from);
        Self {
            excluded_computer_group_ids,
            max_days_since_inventory_report,
        }
    }

    pub fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.max_days_since_inventory_report.is_none() {
            missing.push(INVENTORY_WINDOW_PARAMETER.to_owned());
        }
        missing
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.max_days_since_inventory_report.is_none() {
            missing.push(MAX_DAYS_SINCE_INVENTORY_REPORT.key);
        }
        missing
    }

    pub fn decided(&self) -> bool {
        self.max_days_since_inventory_report.is_some()
    }
}

/// Normalized operator parameters for `jamf-pro.antimalware-installed`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProAntimalwareParameters)]
pub struct AntimalwareParameters {
    pub excluded_computer_group_ids: Vec<String>,
    #[schema(required = true)]
    pub max_days_since_inventory_report: Option<u32>,
    /// Lowercased, trimmed, sorted, and deduplicated approved application names or bundle IDs.
    /// `None` while unset; `Some([])` when explicitly set to none (also undecided).
    #[schema(required = true)]
    pub approved_applications: Option<Vec<String>>,
}

impl AntimalwareParameters {
    pub fn from_settings(settings: &Settings) -> Self {
        let excluded_computer_group_ids = normalize_group_ids(
            settings
                .names(EXCLUDED_COMPUTER_GROUP_IDS.key)
                .unwrap_or_default(),
        );
        let max_days_since_inventory_report = settings
            .days(MAX_DAYS_SINCE_INVENTORY_REPORT.key)
            .map(u32::from);
        let approved_applications = settings
            .names(APPROVED_ANTIMALWARE_APPLICATIONS.key)
            .map(normalize_app_identifiers);
        Self {
            excluded_computer_group_ids,
            max_days_since_inventory_report,
            approved_applications,
        }
    }

    pub fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.max_days_since_inventory_report.is_none() {
            missing.push(INVENTORY_WINDOW_PARAMETER.to_owned());
        }
        if self
            .approved_applications
            .as_deref()
            .is_none_or(<[String]>::is_empty)
        {
            missing.push(APPROVED_APPS_PARAMETER.to_owned());
        }
        missing
    }

    pub fn missing_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.max_days_since_inventory_report.is_none() {
            missing.push(MAX_DAYS_SINCE_INVENTORY_REPORT.key);
        }
        if self
            .approved_applications
            .as_deref()
            .is_none_or(<[String]>::is_empty)
        {
            missing.push(APPROVED_ANTIMALWARE_APPLICATIONS.key);
        }
        missing
    }

    pub fn decided(&self) -> bool {
        self.max_days_since_inventory_report.is_some()
            && self
                .approved_applications
                .as_deref()
                .is_some_and(|apps| !apps.is_empty())
    }
}

fn normalize_group_ids(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|id| id.trim().to_owned())
        .filter(|id| valid_group_id(id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalize_app_identifiers(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| valid_app_identifier(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One installed application read from a computer's `APPLICATIONS` section.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProApplication)]
pub struct Application {
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub bundle_id: Option<String>,
    #[schema(required = true)]
    pub version: Option<String>,
}

/// One computer record captured from `GET /api/v4/computers-inventory`. Holds only the fields
/// required for FileVault and anti-malware evidence; never holds recovery keys or passwords.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProComputer)]
pub struct Computer {
    pub id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub managed: Option<bool>,
    #[schema(required = true)]
    pub report_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub partition_name: Option<String>,
    #[schema(required = true)]
    pub filevault_state: Option<String>,
    #[schema(required = true)]
    pub filevault_percent: Option<i32>,
    #[schema(required = true)]
    pub encryption_configuration_name: Option<String>,
    pub group_ids: Vec<String>,
    #[schema(required = true)]
    pub applications: Option<Vec<Application>>,
    /// `SECURITY.firewallEnabled`; absent when Jamf Pro did not state it and in receipts recorded
    /// before it was read. No test judges it; the device register shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_enabled: Option<bool>,
}

/// Everything one Jamf Pro run observed, plus the operator parameters it ran with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProInputs)]
pub struct Inputs {
    pub server_host: String,
    pub observed_at: DateTime<Utc>,
    pub filevault_parameters: FileVaultParameters,
    pub antimalware_parameters: AntimalwareParameters,
    /// Jamf Pro privileges the server refused (for example `Read Computers` on HTTP 403).
    pub missing_privileges: Vec<String>,
    #[schema(required = true)]
    pub expected_total_computers: Option<u64>,
    pub computers: Vec<Computer>,
    #[schema(required = true)]
    pub computers_error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JamfProOutcome)]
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

/// What `jamf-pro.filevault-enabled` established for one computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JamfProFileVaultStanding)]
pub enum FileVaultStanding {
    /// In scope, recent inventory report, boot partition reports `ENCRYPTED`.
    Encrypted,
    /// In scope, recent inventory report, boot partition reports `UNENCRYPTED`, `DECRYPTED`,
    /// `DECRYPTING`, `DECRYPTING_PAUSED`, or `INELIGIBLE`.
    NotEncrypted,
    /// In scope, recent inventory report, boot partition reports `UNKNOWN`, `ENCRYPTING`,
    /// `ENCRYPTING_PAUSED`, `OPTIMIZING`, or `RESTART_NEEDED`.
    UndecidedState,
    /// In scope, recent inventory report, boot partition FileVault state missing or unrecognized.
    StateUnknown,
    /// In scope, inventory report missing, older than the operator's window or in the future.
    InventoryStale,
    /// Jamf Pro did not report whether the computer is managed.
    ManagementUnknown,
    /// A required operator parameter is not set.
    NotDecided,
    /// Unmanaged (`remoteManagement.managed = false`) or in an excluded computer group.
    OutOfScope,
}

impl FileVaultStanding {
    fn undecided(self) -> bool {
        matches!(
            self,
            Self::UndecidedState
                | Self::StateUnknown
                | Self::InventoryStale
                | Self::ManagementUnknown
                | Self::NotDecided
        )
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Encrypted => Some(Outcome::Passed),
            Self::NotEncrypted => Some(Outcome::Failed),
            Self::OutOfScope => None,
            _ => Some(Outcome::InsufficientEvidence),
        }
    }
}

/// Per-computer FileVault receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProFileVaultComputerResult)]
pub struct FileVaultComputerResult {
    pub computer_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub partition_name: Option<String>,
    #[schema(required = true)]
    pub filevault_state: Option<String>,
    #[schema(required = true)]
    pub filevault_percent: Option<i32>,
    #[schema(required = true)]
    pub encryption_configuration_name: Option<String>,
    #[schema(required = true)]
    pub report_date: Option<DateTime<Utc>>,
    pub standing: FileVaultStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProFileVaultAssessment)]
pub struct FileVaultAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub encrypted: u32,
    pub not_encrypted: u32,
    pub undecided: u32,
    pub computers: Vec<FileVaultComputerResult>,
}

/// What `jamf-pro.antimalware-installed` established for one computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JamfProAntimalwareStanding)]
pub enum AntimalwareStanding {
    /// In scope, recent inventory report, at least one approved application found.
    Installed,
    /// In scope, recent inventory report, no approved application found.
    Missing,
    /// In scope, recent inventory report, `APPLICATIONS` section absent from the computer record.
    ApplicationsUnknown,
    /// In scope, inventory report missing, older than the operator's window or in the future.
    InventoryStale,
    /// Jamf Pro did not report whether the computer is managed.
    ManagementUnknown,
    /// A required operator parameter is not set (or approved list is empty).
    NotDecided,
    /// Unmanaged (`remoteManagement.managed = false`) or in an excluded computer group.
    OutOfScope,
}

impl AntimalwareStanding {
    fn undecided(self) -> bool {
        matches!(
            self,
            Self::ApplicationsUnknown
                | Self::InventoryStale
                | Self::ManagementUnknown
                | Self::NotDecided
        )
    }

    fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Installed => Some(Outcome::Passed),
            Self::Missing => Some(Outcome::Failed),
            Self::OutOfScope => None,
            _ => Some(Outcome::InsufficientEvidence),
        }
    }
}

/// Per-computer anti-malware receipt record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProAntimalwareComputerResult)]
pub struct AntimalwareComputerResult {
    pub computer_id: String,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub user_email: Option<String>,
    #[schema(required = true)]
    pub report_date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub matched_application: Option<Application>,
    pub standing: AntimalwareStanding,
    #[schema(required = true)]
    pub outcome: Option<Outcome>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProAntimalwareAssessment)]
pub struct AntimalwareAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub in_scope: u32,
    pub installed: u32,
    pub missing: u32,
    pub undecided: u32,
    pub computers: Vec<AntimalwareComputerResult>,
}

/// Deduplicates computers by Jamf Pro ID (the last occurrence wins), ordered by ID.
pub(crate) fn latest_by_id(computers: &[Computer]) -> Vec<&Computer> {
    let mut latest = BTreeMap::new();
    for computer in computers {
        latest.insert(computer.id.as_str(), computer);
    }
    latest.into_values().collect()
}

/// When a computer last sent its inventory; `None` when Jamf Pro reported no time or one in the
/// future.
fn known_report_date(computer: &Computer, observed_at: DateTime<Utc>) -> Option<DateTime<Utc>> {
    computer
        .report_date
        .filter(|reported| !device_roster::is_future_contact(*reported, observed_at))
}

fn excluded_by_group(computer: &Computer, excluded_group_ids: &[String]) -> bool {
    computer.group_ids.iter().any(|group_id| {
        let trimmed = group_id.trim();
        excluded_group_ids
            .iter()
            .any(|excluded| excluded == trimmed)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileVaultStateClass {
    Encrypted,
    NotEncrypted,
    Undecided,
    Unknown,
}

fn classify_filevault_state(state: Option<&str>) -> FileVaultStateClass {
    let Some(state) = state.map(str::trim).filter(|value| !value.is_empty()) else {
        return FileVaultStateClass::Unknown;
    };
    match state.to_ascii_uppercase().as_str() {
        "ENCRYPTED" => FileVaultStateClass::Encrypted,
        "UNENCRYPTED" | "DECRYPTED" | "DECRYPTING" | "DECRYPTING_PAUSED" | "INELIGIBLE" => {
            FileVaultStateClass::NotEncrypted
        }
        "UNKNOWN" | "ENCRYPTING" | "ENCRYPTING_PAUSED" | "OPTIMIZING" | "RESTART_NEEDED" => {
            FileVaultStateClass::Undecided
        }
        _ => FileVaultStateClass::Unknown,
    }
}

fn filevault_standing(
    computer: &Computer,
    parameters: &FileVaultParameters,
    observed_at: DateTime<Utc>,
) -> (FileVaultStanding, String) {
    if computer.managed == Some(false) {
        return (
            FileVaultStanding::OutOfScope,
            "Out of scope: computer is unmanaged in Jamf Pro.".to_owned(),
        );
    }
    if excluded_by_group(computer, &parameters.excluded_computer_group_ids) {
        return (
            FileVaultStanding::OutOfScope,
            "Out of scope: computer belongs to an excluded Jamf Pro computer group.".to_owned(),
        );
    }
    let Some(days) = parameters.max_days_since_inventory_report else {
        return (
            FileVaultStanding::NotDecided,
            format!("Undecided: operator parameter {INVENTORY_WINDOW_PARAMETER} is not set."),
        );
    };
    if computer.managed.is_none() {
        return (
            FileVaultStanding::ManagementUnknown,
            "Undecided: Jamf Pro did not report whether the computer is managed.".to_owned(),
        );
    }
    if computer
        .report_date
        .is_some_and(|contact| device_roster::is_future_contact(contact, observed_at))
    {
        return (
            FileVaultStanding::InventoryStale,
            device_roster::FUTURE_CONTACT_REASON.to_owned(),
        );
    }
    let recent = computer
        .report_date
        .is_some_and(|reported| observed_at - reported <= Duration::days(i64::from(days)));
    if !recent {
        return (
            FileVaultStanding::InventoryStale,
            "Undecided: inventory report is missing or older than the operator's window."
                .to_owned(),
        );
    }
    match classify_filevault_state(computer.filevault_state.as_deref()) {
        FileVaultStateClass::Encrypted => (
            FileVaultStanding::Encrypted,
            "Boot volume reports FileVault ENCRYPTED.".to_owned(),
        ),
        FileVaultStateClass::NotEncrypted => (
            FileVaultStanding::NotEncrypted,
            format!(
                "Boot volume reports FileVault {}.",
                computer.filevault_state.as_deref().unwrap_or("UNENCRYPTED")
            ),
        ),
        FileVaultStateClass::Undecided => (
            FileVaultStanding::UndecidedState,
            format!(
                "Undecided: boot volume FileVault state is {} (in progress or undecided, never a pass).",
                computer.filevault_state.as_deref().unwrap_or("UNKNOWN")
            ),
        ),
        FileVaultStateClass::Unknown => (
            FileVaultStanding::StateUnknown,
            "Undecided: boot volume FileVault state is missing or unrecognized.".to_owned(),
        ),
    }
}

fn matched_application(
    applications: &[Application],
    approved_normalized: &[String],
) -> Option<Application> {
    let mut sorted: Vec<&Application> = applications.iter().collect();
    sorted.sort();
    sorted
        .into_iter()
        .find(|app| application_matches(app, approved_normalized))
        .cloned()
}

fn application_matches(app: &Application, approved_normalized: &[String]) -> bool {
    let matches_value = |value: Option<&str>| {
        value.is_some_and(|raw| {
            let normalized = raw.trim().to_ascii_lowercase();
            !normalized.is_empty() && approved_normalized.iter().any(|item| item == &normalized)
        })
    };
    matches_value(app.name.as_deref()) || matches_value(app.bundle_id.as_deref())
}

fn antimalware_standing(
    computer: &Computer,
    parameters: &AntimalwareParameters,
    observed_at: DateTime<Utc>,
) -> (AntimalwareStanding, Option<Application>, String) {
    if computer.managed == Some(false) {
        return (
            AntimalwareStanding::OutOfScope,
            None,
            "Out of scope: computer is unmanaged in Jamf Pro.".to_owned(),
        );
    }
    if excluded_by_group(computer, &parameters.excluded_computer_group_ids) {
        return (
            AntimalwareStanding::OutOfScope,
            None,
            "Out of scope: computer belongs to an excluded Jamf Pro computer group.".to_owned(),
        );
    }
    let Some(days) = parameters.max_days_since_inventory_report else {
        return (
            AntimalwareStanding::NotDecided,
            None,
            format!("Undecided: operator parameter {INVENTORY_WINDOW_PARAMETER} is not set."),
        );
    };
    let Some(approved) = parameters
        .approved_applications
        .as_deref()
        .filter(|list| !list.is_empty())
    else {
        return (
            AntimalwareStanding::NotDecided,
            None,
            format!("Undecided: operator parameter {APPROVED_APPS_PARAMETER} is not set."),
        );
    };
    if computer.managed.is_none() {
        return (
            AntimalwareStanding::ManagementUnknown,
            None,
            "Undecided: Jamf Pro did not report whether the computer is managed.".to_owned(),
        );
    }
    if computer
        .report_date
        .is_some_and(|contact| device_roster::is_future_contact(contact, observed_at))
    {
        return (
            AntimalwareStanding::InventoryStale,
            None,
            device_roster::FUTURE_CONTACT_REASON.to_owned(),
        );
    }
    let recent = computer
        .report_date
        .is_some_and(|reported| observed_at - reported <= Duration::days(i64::from(days)));
    if !recent {
        return (
            AntimalwareStanding::InventoryStale,
            None,
            "Undecided: inventory report is missing or older than the operator's window."
                .to_owned(),
        );
    }
    let Some(applications) = computer.applications.as_deref() else {
        return (
            AntimalwareStanding::ApplicationsUnknown,
            None,
            "Undecided: Jamf Pro did not return the APPLICATIONS section for this computer."
                .to_owned(),
        );
    };
    match matched_application(applications, approved) {
        Some(matched) => {
            let label = matched
                .name
                .as_deref()
                .or(matched.bundle_id.as_deref())
                .unwrap_or("approved application");
            let version = matched
                .version
                .as_deref()
                .map(|v| format!(" ({v})"))
                .unwrap_or_default();
            let detail = format!("Approved application {label}{version} is installed.");
            (AntimalwareStanding::Installed, Some(matched), detail)
        }
        None => (
            AntimalwareStanding::Missing,
            None,
            "None of the operator's approved anti-malware or EDR applications is listed in inventory."
                .to_owned(),
        ),
    }
}

fn coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    if !inputs.missing_privileges.is_empty() {
        coverage = coverage.and(
            !inputs.computers.is_empty(),
            CoverageReason::MissingPermission,
        );
    }
    if let Some(error) = inputs.computers_error {
        coverage = coverage.and(!inputs.computers.is_empty(), coverage_reason(error));
    }
    coverage
}

pub(crate) fn source_error_reason(error: SourceError) -> String {
    match error {
        SourceError::SecretUnreadable => {
            "The Jamf Pro client secret file could not be read on the server, is empty, or is invalid."
                .to_owned()
        }
        SourceError::Authentication => {
            "Jamf Pro rejected the API client credentials or bearer token.".to_owned()
        }
        SourceError::PrivilegeDenied => format!(
            "Jamf Pro denied access because the API role lacks the {READ_COMPUTERS_PRIVILEGE} privilege."
        ),
        SourceError::UnsupportedVersion => format!(
            "Jamf Pro returned HTTP 404 for a required endpoint; Open Compliance requires Jamf Pro {MIN_JAMF_PRO_VERSION} or later (supporting POST {TOKEN_PATH} and GET {INVENTORY_PATH})."
        ),
        SourceError::RateLimited => {
            "Jamf Pro rate limited requests before the computer inventory completed.".to_owned()
        }
        SourceError::PaginationGap => {
            "The Jamf Pro computer inventory listing stopped before reaching totalCount.".to_owned()
        }
        SourceError::Unavailable => {
            "Jamf Pro was unavailable while reading the computer inventory.".to_owned()
        }
        SourceError::InvalidResponse => {
            "Jamf Pro returned an invalid computer inventory response.".to_owned()
        }
        SourceError::ResponseTooLarge => format!(
            "Jamf Pro returned a computer inventory response, but {}.",
            open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
        ),
    }
}

pub fn assess_filevault(inputs: &Inputs) -> FileVaultAssessment {
    let mut coverage = coverage(inputs);
    let mut computers: Vec<FileVaultComputerResult> = latest_by_id(&inputs.computers)
        .into_iter()
        .map(|computer| {
            let (standing, reason) =
                filevault_standing(computer, &inputs.filevault_parameters, inputs.observed_at);
            FileVaultComputerResult {
                computer_id: computer.id.clone(),
                serial_number: computer.serial_number.clone(),
                name: computer.name.clone(),
                user_email: computer.user_email.clone(),
                partition_name: computer.partition_name.clone(),
                filevault_state: computer.filevault_state.clone(),
                filevault_percent: computer.filevault_percent,
                encryption_configuration_name: computer.encryption_configuration_name.clone(),
                report_date: computer.report_date,
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    computers.sort_by(|a, b| {
        (&a.serial_number, &a.computer_id).cmp(&(&b.serial_number, &b.computer_id))
    });

    let counts = (|| {
        let encrypted = checked_count(&computers, |c| c.standing == FileVaultStanding::Encrypted)?;
        let not_encrypted = checked_count(&computers, |c| {
            c.standing == FileVaultStanding::NotEncrypted
        })?;
        let undecided = checked_count(&computers, |c| c.standing.undecided())?;
        let in_scope = encrypted
            .checked_add(not_encrypted)?
            .checked_add(undecided)?;
        Some((in_scope, encrypted, not_encrypted, undecided))
    })();
    let (in_scope, encrypted, not_encrypted, undecided, overflow) = match counts {
        Some((in_scope, encrypted, not_encrypted, undecided)) => {
            (in_scope, encrypted, not_encrypted, undecided, false)
        }
        None => (u32::MAX, 0, 0, u32::MAX, true),
    };

    let missing_parameters = inputs.filevault_parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Computer counts exceeded supported bounds.".to_owned(),
        )
    } else if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Required operator parameter not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else if not_encrypted > 0 {
        (
            Outcome::Failed,
            format!(
                "{not_encrypted} of {in_scope} managed Macs in scope do not have FileVault enabled on the boot volume."
            ),
        )
    } else if let Some(error) = inputs.computers_error {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Jamf Pro computer inventory coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No managed Macs were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed Macs in scope are undecided (stale or future inventory date, or in-progress/unknown FileVault state)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {encrypted} managed Macs in scope report FileVault ENCRYPTED with recent inventory reports."
            ),
        )
    };

    FileVaultAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        encrypted,
        not_encrypted,
        undecided,
        computers,
    }
}

pub fn assess_antimalware(inputs: &Inputs) -> AntimalwareAssessment {
    let mut coverage = coverage(inputs);
    let mut computers: Vec<AntimalwareComputerResult> = latest_by_id(&inputs.computers)
        .into_iter()
        .map(|computer| {
            let (standing, matched_application, reason) =
                antimalware_standing(computer, &inputs.antimalware_parameters, inputs.observed_at);
            AntimalwareComputerResult {
                computer_id: computer.id.clone(),
                serial_number: computer.serial_number.clone(),
                name: computer.name.clone(),
                user_email: computer.user_email.clone(),
                report_date: computer.report_date,
                matched_application,
                standing,
                outcome: standing.outcome(),
                reason,
            }
        })
        .collect();
    computers.sort_by(|a, b| {
        (&a.serial_number, &a.computer_id).cmp(&(&b.serial_number, &b.computer_id))
    });

    let counts = (|| {
        let installed =
            checked_count(&computers, |c| c.standing == AntimalwareStanding::Installed)?;
        let missing = checked_count(&computers, |c| c.standing == AntimalwareStanding::Missing)?;
        let undecided = checked_count(&computers, |c| c.standing.undecided())?;
        let in_scope = installed.checked_add(missing)?.checked_add(undecided)?;
        Some((in_scope, installed, missing, undecided))
    })();
    let (in_scope, installed, missing, undecided, overflow) = match counts {
        Some((in_scope, installed, missing, undecided)) => {
            (in_scope, installed, missing, undecided, false)
        }
        None => (u32::MAX, 0, 0, u32::MAX, true),
    };

    let missing_parameters = inputs.antimalware_parameters.missing();
    let (outcome, reason) = if overflow {
        (
            Outcome::InsufficientEvidence,
            "Computer counts exceeded supported bounds.".to_owned(),
        )
    } else if !missing_parameters.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Required operator parameter not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else if missing > 0 {
        (
            Outcome::Failed,
            format!(
                "{missing} of {in_scope} managed Macs in scope do not have an approved anti-malware or EDR application installed."
            ),
        )
    } else if let Some(error) = inputs.computers_error {
        (Outcome::InsufficientEvidence, source_error_reason(error))
    } else if coverage.state() != CoverageState::Complete {
        (
            Outcome::InsufficientEvidence,
            "Jamf Pro computer inventory coverage is incomplete.".to_owned(),
        )
    } else if in_scope == 0 {
        (
            Outcome::InsufficientEvidence,
            "No managed Macs were found in scope.".to_owned(),
        )
    } else if undecided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{undecided} of {in_scope} managed Macs in scope are undecided (stale or future inventory date, or missing application data)."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {installed} managed Macs in scope have an approved anti-malware or EDR application installed with recent inventory reports."
            ),
        )
    };

    AntimalwareAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        in_scope,
        installed,
        missing,
        undecided,
        computers,
    }
}

/// Whether `Read Computers` was granted during the run.
pub fn privilege_granted(inputs: &Inputs) -> Option<bool> {
    match inputs.computers_error {
        None => Some(true),
        Some(SourceError::PrivilegeDenied) => Some(false),
        Some(_) => (!inputs.computers.is_empty()).then_some(true),
    }
}

fn filevault_observation(
    computer: &FileVaultComputerResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let percent = computer
        .filevault_percent
        .map_or_else(|| "unknown".to_owned(), |value| format!("{value}%"));
    let detail = format!(
        "Name {}; serial {}; user {}; partition {}; FileVault state {} ({percent}); encryption configuration {}; last inventory report {}. {}",
        computer.name.as_deref().unwrap_or("unknown"),
        computer.serial_number.as_deref().unwrap_or("unknown"),
        computer.user_email.as_deref().unwrap_or("unassigned"),
        computer.partition_name.as_deref().unwrap_or("unknown"),
        computer.filevault_state.as_deref().unwrap_or("unknown"),
        computer
            .encryption_configuration_name
            .as_deref()
            .unwrap_or("none"),
        format_when(computer.report_date, "never"),
        computer.reason,
    );
    Observation {
        key: format!("computer-{}", computer.computer_id),
        label: format!(
            "Mac {}",
            computer
                .serial_number
                .as_deref()
                .or(computer.name.as_deref())
                .unwrap_or(&computer.computer_id)
        ),
        detail,
        source: format!("{SOURCE}, computer {}", computer.computer_id),
        observed_at,
    }
}

fn antimalware_observation(
    computer: &AntimalwareComputerResult,
    observed_at: DateTime<Utc>,
) -> Observation {
    let app_text = match &computer.matched_application {
        Some(app) => format!(
            "{} (bundle {}, version {})",
            app.name.as_deref().unwrap_or("unknown"),
            app.bundle_id.as_deref().unwrap_or("unknown"),
            app.version.as_deref().unwrap_or("unknown"),
        ),
        None => "none".to_owned(),
    };
    let detail = format!(
        "Name {}; serial {}; user {}; matched application {}; last inventory report {}. {}",
        computer.name.as_deref().unwrap_or("unknown"),
        computer.serial_number.as_deref().unwrap_or("unknown"),
        computer.user_email.as_deref().unwrap_or("unassigned"),
        app_text,
        format_when(computer.report_date, "never"),
        computer.reason,
    );
    Observation {
        key: format!("computer-{}", computer.computer_id),
        label: format!(
            "Mac {}",
            computer
                .serial_number
                .as_deref()
                .or(computer.name.as_deref())
                .unwrap_or(&computer.computer_id)
        ),
        detail,
        source: format!("{SOURCE}, computer {}", computer.computer_id),
        observed_at,
    }
}

fn sorted_unique(values: &[String], check: impl Fn(&str) -> bool) -> bool {
    values.iter().all(|v| check(v)) && values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Summary of in-scope managed (or management-unknown) computers for `jamf-pro.filevault-enabled`,
/// bounded independently of fleet size and unrelated Jamf Pro static/smart computer groups so
/// portable check exports always fit within `portable::MAX_BYTES` while replaying accurately
/// against the recorded `excluded_computer_group_ids` and `max_days_since_inventory_report`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FileVaultJudged {
    excluded_computer_group_ids: Vec<String>,
    encrypted: u32,
    oldest_encrypted_report_at: Option<DateTime<Utc>>,
    not_encrypted: u32,
    newest_not_encrypted_report_at: Option<DateTime<Utc>>,
    undecided: u32,
}

impl FileVaultJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let excluded_computer_group_ids = normalize_group_ids(
            inputs
                .filevault_parameters
                .excluded_computer_group_ids
                .clone(),
        );
        let mut judged = Self {
            excluded_computer_group_ids,
            ..Self::default()
        };
        for computer in latest_by_id(&inputs.computers) {
            if computer.managed == Some(false)
                || excluded_by_group(computer, &judged.excluded_computer_group_ids)
            {
                continue;
            }
            if computer.managed.is_none() {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            }
            let Some(reported) = known_report_date(computer, inputs.observed_at) else {
                judged.undecided = judged.undecided.checked_add(1)?;
                continue;
            };
            match classify_filevault_state(computer.filevault_state.as_deref()) {
                FileVaultStateClass::Encrypted => {
                    judged.encrypted = judged.encrypted.checked_add(1)?;
                    judged.oldest_encrypted_report_at = Some(
                        judged
                            .oldest_encrypted_report_at
                            .map_or(reported, |oldest| oldest.min(reported)),
                    );
                }
                FileVaultStateClass::NotEncrypted => {
                    judged.not_encrypted = judged.not_encrypted.checked_add(1)?;
                    judged.newest_not_encrypted_report_at = Some(
                        judged
                            .newest_not_encrypted_report_at
                            .map_or(reported, |newest| newest.max(reported)),
                    );
                }
                FileVaultStateClass::Undecided | FileVaultStateClass::Unknown => {
                    judged.undecided = judged.undecided.checked_add(1)?;
                }
            }
        }
        Some(judged)
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        if self.excluded_computer_group_ids != expected_excluded
            || !sorted_unique(&self.excluded_computer_group_ids, valid_group_id)
            || (self.encrypted > 0) != self.oldest_encrypted_report_at.is_some()
            || (self.not_encrypted > 0) != self.newest_not_encrypted_report_at.is_some()
        {
            return false;
        }
        self.encrypted
            .checked_add(self.not_encrypted)
            .and_then(|total| total.checked_add(self.undecided))
            .is_some()
    }

    fn outcome(
        &self,
        parameters: &FileVaultParameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let Some(days) = parameters.max_days_since_inventory_report else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let has_in_scope = self.encrypted > 0 || self.not_encrypted > 0 || self.undecided > 0;
        let mut has_undecided = self.undecided > 0;
        let mut has_not_encrypted = false;
        if let Some(newest) = self.newest_not_encrypted_report_at {
            if observed_at - newest <= window {
                has_not_encrypted = true;
            } else {
                has_undecided = true;
            }
        }
        if let Some(oldest) = self.oldest_encrypted_report_at
            && observed_at - oldest > window
        {
            has_undecided = true;
        }
        Some(if has_not_encrypted {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_filevault(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(FILEVAULT_PARAMETERS.parameters) {
        return None;
    }
    let parameters = FileVaultParameters::from_settings(&judged.settings);
    let inputs = serde_json::from_value::<FileVaultJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_computer_group_ids))?;
    inputs.outcome(&parameters, judged.finished_at)
}

/// In-scope managed (or management-unknown) computers sharing one matched approved application
/// identifier (or `None` when no approved application matched), bounded independently of fleet
/// size and unrelated Jamf Pro static/smart computer groups so portable check exports always fit
/// within `portable::MAX_BYTES`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AntimalwareBucket {
    /// Lowercased, trimmed approved application name or bundle identifier matched on these
    /// in-scope computers; `None` when no approved application was matched.
    matched_key: Option<String>,
    with_report: u32,
    oldest_report_at: Option<DateTime<Utc>>,
    newest_report_at: Option<DateTime<Utc>>,
    undecided: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AntimalwareJudged {
    excluded_computer_group_ids: Vec<String>,
    buckets: Vec<AntimalwareBucket>,
}

fn first_matched_approved_key(
    applications: &[Application],
    approved_normalized: &[String],
) -> Option<String> {
    let mut matched = BTreeSet::new();
    for app in applications {
        for raw in [app.name.as_deref(), app.bundle_id.as_deref()]
            .into_iter()
            .flatten()
        {
            let normalized = raw.trim().to_ascii_lowercase();
            if !normalized.is_empty() && approved_normalized.iter().any(|item| item == &normalized)
            {
                matched.insert(normalized);
            }
        }
    }
    matched.into_iter().next()
}

impl AntimalwareJudged {
    fn of(inputs: &Inputs) -> Option<Self> {
        let excluded_computer_group_ids = normalize_group_ids(
            inputs
                .antimalware_parameters
                .excluded_computer_group_ids
                .clone(),
        );
        let approved = inputs
            .antimalware_parameters
            .approved_applications
            .clone()
            .map(normalize_app_identifiers)
            .unwrap_or_default();
        let mut by_key: BTreeMap<Option<String>, AntimalwareBucket> = BTreeMap::new();
        for computer in latest_by_id(&inputs.computers) {
            if computer.managed == Some(false)
                || excluded_by_group(computer, &excluded_computer_group_ids)
            {
                continue;
            }
            if computer.managed.is_none()
                || known_report_date(computer, inputs.observed_at).is_none()
                || computer.applications.is_none()
            {
                let entry = by_key.entry(None).or_insert_with(|| AntimalwareBucket {
                    matched_key: None,
                    ..AntimalwareBucket::default()
                });
                entry.undecided = entry.undecided.checked_add(1)?;
                continue;
            }
            let reported = known_report_date(computer, inputs.observed_at)?;
            let apps = computer.applications.as_deref()?;
            let matched_key = first_matched_approved_key(apps, &approved);
            let entry = by_key
                .entry(matched_key.clone())
                .or_insert_with(|| AntimalwareBucket {
                    matched_key,
                    ..AntimalwareBucket::default()
                });
            entry.with_report = entry.with_report.checked_add(1)?;
            entry.oldest_report_at = Some(
                entry
                    .oldest_report_at
                    .map_or(reported, |oldest| oldest.min(reported)),
            );
            entry.newest_report_at = Some(
                entry
                    .newest_report_at
                    .map_or(reported, |newest| newest.max(reported)),
            );
        }
        Some(Self {
            excluded_computer_group_ids,
            buckets: by_key.into_values().collect(),
        })
    }

    fn consistent(&self, expected_excluded: &[String]) -> bool {
        if self.excluded_computer_group_ids != expected_excluded
            || !sorted_unique(&self.excluded_computer_group_ids, valid_group_id)
        {
            return false;
        }
        let mut total = Some(0u32);
        let mut previous: Option<&Option<String>> = None;
        for bucket in &self.buckets {
            if let Some(key) = bucket.matched_key.as_deref()
                && (!valid_app_identifier(key)
                    || key.trim() != key
                    || key.to_ascii_lowercase() != key)
            {
                return false;
            }
            if previous.is_some_and(|prev| prev >= &bucket.matched_key) {
                return false;
            }
            previous = Some(&bucket.matched_key);
            if (bucket.with_report > 0)
                != (bucket.oldest_report_at.is_some() && bucket.newest_report_at.is_some())
                || (bucket.with_report == 0 && bucket.undecided == 0)
            {
                return false;
            }
            if let (Some(oldest), Some(newest)) = (bucket.oldest_report_at, bucket.newest_report_at)
                && oldest > newest
            {
                return false;
            }
            total = total
                .and_then(|count| count.checked_add(bucket.with_report))
                .and_then(|count| count.checked_add(bucket.undecided));
        }
        total.is_some()
    }

    fn outcome(
        &self,
        parameters: &AntimalwareParameters,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let Some(days) = parameters.max_days_since_inventory_report else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let Some(approved) = parameters
            .approved_applications
            .as_deref()
            .filter(|list| !list.is_empty())
        else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        let approved_set: BTreeSet<&str> = approved.iter().map(String::as_str).collect();
        let mut has_in_scope = false;
        let mut has_undecided = false;
        let mut has_missing = false;
        for bucket in &self.buckets {
            has_in_scope = true;
            if bucket.undecided > 0 {
                has_undecided = true;
            }
            if bucket.with_report > 0 {
                let installed = bucket
                    .matched_key
                    .as_deref()
                    .is_some_and(|key| approved_set.contains(key));
                if installed {
                    if let Some(oldest) = bucket.oldest_report_at
                        && observed_at - oldest > window
                    {
                        has_undecided = true;
                    }
                } else if let Some(newest) = bucket.newest_report_at {
                    if observed_at - newest <= window {
                        has_missing = true;
                    } else {
                        has_undecided = true;
                    }
                }
            }
        }
        Some(if has_missing {
            ContractOutcome::Failed
        } else if has_undecided || !has_in_scope {
            ContractOutcome::InsufficientEvidence
        } else {
            ContractOutcome::Passed
        })
    }
}

fn judge_antimalware(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(ANTIMALWARE_PARAMETERS.parameters) {
        return None;
    }
    let parameters = AntimalwareParameters::from_settings(&judged.settings);
    let inputs = serde_json::from_value::<AntimalwareJudged>(judged.judged.clone())
        .ok()
        .filter(|parsed| parsed.consistent(&parameters.excluded_computer_group_ids))?;
    inputs.outcome(&parameters, judged.finished_at)
}

fn common_error_observations(
    inputs: &Inputs,
    missing_parameters: &[String],
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let mut facts = Vec::new();
    for name in missing_parameters {
        facts.push(Observation {
            key: format!("parameter-{name}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {name} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }
    for privilege in &inputs.missing_privileges {
        facts.push(Observation {
            key: format!("privilege-{}", privilege.to_ascii_lowercase().replace(' ', "-")),
            label: "Privilege not granted".to_owned(),
            detail: format!(
                "Jamf Pro refused the computer inventory request that requires the {privilege} privilege."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.computers_error
        && error != SourceError::PrivilegeDenied
    {
        facts.push(Observation {
            key: "collection-error".to_owned(),
            label: "Collection incomplete".to_owned(),
            detail: source_error_reason(error),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Jamf Pro server configuration".to_owned()
            } else {
                SOURCE.to_owned()
            },
            observed_at: finished_at,
        });
    }
    facts
}

/// Builds the connector-contract [`CheckResult`] for `jamf-pro.filevault-enabled`, trimming
/// per-computer observations only when needed so portable exports stay within `MAX_BYTES`.
pub fn filevault_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &FileVaultAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "computers".to_owned(),
        label: "Managed Macs in scope".to_owned(),
        detail: format!(
            "{} of {} managed Macs in scope have FileVault enabled; {} not encrypted, {} undecided. {}",
            assessment.encrypted,
            assessment.in_scope,
            assessment.not_encrypted,
            assessment.undecided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(common_error_observations(
        inputs,
        &assessment.missing_parameters,
        finished_at,
    ));
    let judged = FileVaultJudged::of(inputs)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
    let blocking_settings = inputs.filevault_parameters.missing_keys();
    let mut listed: Vec<&FileVaultComputerResult> = assessment
        .computers
        .iter()
        .filter(|computer| computer.standing != FileVaultStanding::OutOfScope)
        .collect();
    listed.sort_by_key(|computer| match computer.standing {
        FileVaultStanding::NotEncrypted => 0,
        FileVaultStanding::Encrypted => 2,
        _ => 1,
    });
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|computer| filevault_observation(computer, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "computers-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more managed Macs in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: FILEVAULT_RULE,
                target: Target {
                    id: inputs.server_host.clone(),
                    name: format!("Jamf Pro {}", inputs.server_host),
                },
                run: CollectionRun {
                    requested_scope: vec!["computers-inventory".to_owned()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "FileVault disk encryption of {} managed Macs in scope on Jamf Pro {}.",
                assessment.in_scope, inputs.server_host
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    with_failed_computers(
        workspace,
        portable::fit_check(workspace, listed.len(), keeping),
        assessment.coverage,
        listed.iter().map(|computer| {
            let name = computer
                .name
                .as_deref()
                .or(computer.serial_number.as_deref());
            (computer.computer_id.as_str(), name, computer.outcome)
        }),
    )
}

/// Builds the connector-contract [`CheckResult`] for `jamf-pro.antimalware-installed`, trimming
/// per-computer observations only when needed so portable exports stay within `MAX_BYTES`.
pub fn antimalware_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &AntimalwareAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;
    let mut facts = vec![Observation {
        key: "computers".to_owned(),
        label: "Managed Macs in scope".to_owned(),
        detail: format!(
            "{} of {} managed Macs in scope have an approved anti-malware or EDR application installed; {} missing, {} undecided. {}",
            assessment.installed,
            assessment.in_scope,
            assessment.missing,
            assessment.undecided,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    facts.extend(common_error_observations(
        inputs,
        &assessment.missing_parameters,
        finished_at,
    ));
    let judged = AntimalwareJudged::of(inputs)
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or_default();
    let blocking_settings = inputs.antimalware_parameters.missing_keys();
    let mut listed: Vec<&AntimalwareComputerResult> = assessment
        .computers
        .iter()
        .filter(|computer| computer.standing != AntimalwareStanding::OutOfScope)
        .collect();
    listed.sort_by_key(|computer| match computer.standing {
        AntimalwareStanding::Missing => 0,
        AntimalwareStanding::Installed => 2,
        _ => 1,
    });
    let keeping = |kept: usize| {
        let mut observations = facts.clone();
        observations.extend(
            listed[..kept]
                .iter()
                .map(|computer| antimalware_observation(computer, finished_at)),
        );
        if kept < listed.len() {
            observations.push(Observation {
                key: "computers-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more managed Macs in scope are counted above and not listed here; the run's receipt holds each of them.",
                    listed.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: ANTIMALWARE_RULE,
                target: Target {
                    id: inputs.server_host.clone(),
                    name: format!("Jamf Pro {}", inputs.server_host),
                },
                run: CollectionRun {
                    requested_scope: vec!["computers-inventory".to_owned()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                coverage: rebuilt_coverage(assessment.coverage, &assessment.coverage_reasons),
            },
            assessment.outcome.contract(),
            observations,
            format!(
                "Approved anti-malware or EDR installation across {} managed Macs in scope on Jamf Pro {}.",
                assessment.in_scope, inputs.server_host
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };
    with_failed_computers(
        workspace,
        portable::fit_check(workspace, listed.len(), keeping),
        assessment.coverage,
        listed.iter().map(|computer| {
            let name = computer
                .name
                .as_deref()
                .or(computer.serial_number.as_deref());
            (computer.computer_id.as_str(), name, computer.outcome)
        }),
    )
}

/// Use the entire in-scope inventory, including computers omitted from the export's observations.
fn with_failed_computers<'a>(
    workspace: &str,
    result: CheckResult,
    coverage: CoverageState,
    computers: impl Iterator<Item = (&'a str, Option<&'a str>, Option<Outcome>)>,
) -> CheckResult {
    if coverage != CoverageState::Complete || result.outcome() != ContractOutcome::Failed {
        return result;
    }
    let mut resources = Vec::new();
    for (id, name, outcome) in computers {
        match outcome {
            Some(Outcome::Passed) => continue,
            Some(Outcome::Failed) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) => {
                resources.push(FailingResource::named_or_id(
                    format!("computer/{id}"),
                    name,
                    id,
                ));
            }
            _ => return result,
        }
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(Some(resources)))
}

/// The stored receipt of one Jamf Pro run: all observed inputs (no secrets, tokens, or recovery
/// keys) and both critical assessments. Replays offline to the exact same outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = JamfProReceipt)]
pub struct Receipt {
    pub filevault_rule_version: String,
    pub antimalware_rule_version: String,
    pub inputs: Inputs,
    pub filevault: FileVaultAssessment,
    pub antimalware: AntimalwareAssessment,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        let filevault = assess_filevault(&inputs);
        let antimalware = assess_antimalware(&inputs);
        Self {
            filevault_rule_version: FILEVAULT_RULE_VERSION.to_owned(),
            antimalware_rule_version: ANTIMALWARE_RULE_VERSION.to_owned(),
            inputs,
            filevault,
            antimalware,
        }
    }

    /// Replays the receipt offline: recomputes `(filevault, antimalware)` outcomes strictly from
    /// `self.inputs`. Returns `None` for any unrecognized rule version.
    pub fn replay(&self) -> Option<(Outcome, Outcome)> {
        (self.filevault_rule_version == FILEVAULT_RULE_VERSION
            && self.antimalware_rule_version == ANTIMALWARE_RULE_VERSION)
            .then(|| {
                (
                    assess_filevault(&self.inputs).outcome,
                    assess_antimalware(&self.inputs).outcome,
                )
            })
    }

    /// Combined outcome across both critical tests for run-level summary storage.
    pub fn overall_outcome(&self) -> Outcome {
        if self.filevault.outcome == Outcome::Failed || self.antimalware.outcome == Outcome::Failed
        {
            Outcome::Failed
        } else if self.filevault.outcome == Outcome::Passed
            && self.antimalware.outcome == Outcome::Passed
        {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}

/// The shared device roster one Jamf Pro run read: every managed Mac
/// (`remoteManagement.managed = true`) from `GET /api/v4/computers-inventory`, complete only when
/// the inventory listing read in full and every computer stated its management flag. A roster read
/// in part lists no devices; the receipt keeps what was read.
pub fn device_roster(inputs: &Inputs) -> device_roster::Roster {
    let incomplete = || device_roster::Roster {
        as_of: inputs.observed_at,
        complete: false,
        devices: Vec::new(),
    };
    if inputs.computers_error.is_some() {
        return incomplete();
    }
    let mut by_id = BTreeMap::new();
    for computer in &inputs.computers {
        by_id.insert(computer.id.as_str(), computer);
    }
    let mut devices = Vec::new();
    for computer in by_id.into_values() {
        match computer.managed {
            Some(false) => continue,
            None => return incomplete(),
            Some(true) => {}
        }
        devices.push(device_roster::Device {
            id: computer.id.clone(),
            serial_number: computer.serial_number.clone(),
            hostname: computer.name.clone(),
            entra_device_id: None,
            platform: device_roster::Platform::Macos,
            source_platform: Some("macOS".to_owned()),
        });
    }
    device_roster::Roster {
        as_of: inputs.observed_at,
        complete: true,
        devices,
    }
}

/// What the Jamf Pro run read about each managed Mac of [`device_roster`]: its assigned user,
/// FileVault state of the boot partition, firewall, approved anti-malware application and last
/// inventory report. A FileVault state that is changing or unknown reports no encryption. Jamf Pro's
/// inventory does not state the screen lock.
pub fn device_postures(inputs: &Inputs) -> Vec<device_roster::DevicePosture> {
    latest_by_id(&inputs.computers)
        .into_iter()
        .map(|computer| {
            let antimalware =
                antimalware_standing(computer, &inputs.antimalware_parameters, inputs.observed_at)
                    .0;
            let window = inputs.filevault_parameters.max_days_since_inventory_report;
            device_roster::DevicePosture {
                device_id: computer.id.clone(),
                user_email: computer.user_email.clone(),
                disk_encrypted: match filevault_standing(
                    computer,
                    &inputs.filevault_parameters,
                    inputs.observed_at,
                )
                .0
                {
                    FileVaultStanding::Encrypted => Some(true),
                    FileVaultStanding::NotEncrypted => Some(false),
                    _ => None,
                },
                firewall: computer.firewall_enabled.filter(|_| {
                    device_roster::reported_within(computer.report_date, inputs.observed_at, window)
                }),
                antivirus: match antimalware {
                    AntimalwareStanding::Installed => Some(true),
                    AntimalwareStanding::Missing => Some(false),
                    _ => None,
                },
                reportable: vec![
                    device_roster::Setting::Firewall,
                    device_roster::Setting::Antivirus,
                ],
                outdated: [
                    computer
                        .firewall_enabled
                        .filter(|_| {
                            device_roster::reported_before(
                                computer.report_date,
                                inputs.observed_at,
                                window,
                            )
                        })
                        .map(|_| device_roster::Setting::Firewall),
                    computer
                        .applications
                        .as_ref()
                        .filter(|_| antimalware == AntimalwareStanding::InventoryStale)
                        .filter(|_| {
                            device_roster::reported_before(
                                computer.report_date,
                                inputs.observed_at,
                                inputs
                                    .antimalware_parameters
                                    .max_days_since_inventory_report,
                            )
                        })
                        .map(|_| device_roster::Setting::Antivirus),
                ]
                .into_iter()
                .flatten()
                .collect(),
                needs_setup: [
                    (window.is_none() && computer.firewall_enabled.is_some())
                        .then_some(device_roster::Setting::Firewall),
                    (antimalware == AntimalwareStanding::NotDecided)
                        .then_some(device_roster::Setting::Antivirus),
                ]
                .into_iter()
                .flatten()
                .collect(),
                left_out: excluded_by_group(
                    computer,
                    &inputs.antimalware_parameters.excluded_computer_group_ids,
                )
                .then_some(device_roster::Setting::Antivirus)
                .into_iter()
                .collect(),
                last_seen_at: computer.report_date,
                ..Default::default()
            }
        })
        .collect()
}
