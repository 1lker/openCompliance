//! The four Microsoft Intune rules (`IAN-221`, `IAN-524`), as pure functions of one Microsoft
//! Graph v1.0 [`Snapshot`] and the workspace's resolved [`test_settings::Settings`]:
//!
//! 1. `microsoft-intune.disk-encryption` (`@1`)
//! 2. `microsoft-intune.antimalware-policy` (`@2`; `@1` replayable)
//! 3. `microsoft-intune.defender-protection-state` (`@2`; `@1` replayable)
//! 4. `microsoft-intune.defender-tamper-protection` (`@1`)
//!
//! Every run stores a [`Receipt`] with all observed inputs and operator parameters, and each
//! recorded [`CheckResult`] carries its recorded settings and compact judged inputs so both
//! [`Receipt::replay`] and `connector_contract::portable::verify_judged` reproduce the exact
//! verdict offline.

pub mod antimalware;
pub mod defender;
pub mod disk_encryption;
pub mod tamper_protection;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, Duration, Utc};
use open_compliance_connectors::device_roster::{self, Setting};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

pub use self::{
    antimalware::{
        ANTIMALWARE_POLICY, ANTIMALWARE_POLICY_PARAMETERS, ANTIMALWARE_POLICY_V1,
        AntimalwareDeviceResult, AntimalwarePolicyAssessment, AntimalwarePolicyParameters,
        AntimalwareStanding, CATALOG_ANTIMALWARE_POLICY, JUDGE as ANTIMALWARE_POLICY_JUDGE,
        JUDGE_V1 as ANTIMALWARE_POLICY_JUDGE_V1,
    },
    defender::{
        CATALOG_DEFENDER_PROTECTION_STATE, DEFENDER_PROTECTION_PARAMETERS,
        DEFENDER_PROTECTION_STATE, DEFENDER_PROTECTION_STATE_V1, DefenderDeviceResult,
        DefenderProtectionAssessment, DefenderProtectionParameters, DefenderStanding,
        JUDGE as DEFENDER_PROTECTION_JUDGE, JUDGE_V1 as DEFENDER_PROTECTION_JUDGE_V1,
    },
    disk_encryption::{
        CATALOG_DISK_ENCRYPTION, DISK_ENCRYPTION, DISK_ENCRYPTION_PARAMETERS,
        DiskEncryptionAssessment, DiskEncryptionDeviceResult, DiskEncryptionParameters,
        DiskEncryptionStanding, JUDGE as DISK_ENCRYPTION_JUDGE,
    },
    tamper_protection::{
        CATALOG_DEFENDER_TAMPER_PROTECTION, DEFENDER_TAMPER_PARAMETERS, DEFENDER_TAMPER_PROTECTION,
        DefenderTamperAssessment, DefenderTamperDeviceResult, DefenderTamperParameters,
        JUDGE as DEFENDER_TAMPER_JUDGE,
    },
};
use super::{
    collect::{CollectScope, Snapshot, SourceError},
    constants::{
        CONFIGURATION_READ, GraphOs, INTUNE_COMPLIANCE_VALIDITY_DEFAULT_DAYS,
        INTUNE_COMPLIANCE_VALIDITY_MAX_DAYS, INTUNE_COMPLIANCE_VALIDITY_MIN_DAYS, INTUNE_LICENCE,
        MANAGED_DEVICES_APP_LIMIT_PER_20S, MANAGED_DEVICES_READ,
        MANAGED_DEVICES_TENANT_LIMIT_PER_20S, OTHER_INTUNE_APP_LIMIT_PER_20S,
        OTHER_INTUNE_TENANT_LIMIT_PER_20S, OwnerType, Platform as IntunePlatform,
        THROTTLING_WINDOW_SECONDS, classify_graph_os, is_config_manager_agent, valid_intune_id,
        valid_owner_type, valid_platform_setting,
    },
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, FailingResource, Observation,
        Outcome as ContractOutcome, RuleIdentity,
        catalog::CatalogRule,
        portable::{self, Judge},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

pub(crate) const COLLECTOR_VERSION: &str = "microsoft-intune-collector@1";
pub(crate) const SOURCE: &str = "Microsoft Graph v1.0 (Intune)";
pub(crate) const SETTINGS_SOURCE: &str = "Open Compliance test settings";

/// Receipt schema version for offline replay compatibility.
pub const RECEIPT_VERSION: &str = "microsoft-intune.receipt@3";
/// Historical `@2` receipt schema version retained for offline replay compatibility.
pub const RECEIPT_V2_VERSION: &str = "microsoft-intune.receipt@2";
/// Historical `@1` receipt schema version retained for offline replay compatibility.
pub(crate) const RECEIPT_V1_VERSION: &str = "microsoft-intune.receipt@1";

/// Research parameter names surfaced in missing-parameter observations.
pub(crate) const MAX_DAYS_SINCE_LAST_SYNC_RESEARCH_NAME: &str = "maxDaysSinceLastSync";
pub(crate) const INCLUDED_OWNER_TYPES_RESEARCH_NAME: &str = "includedOwnerTypes";
pub(crate) const INCLUDED_PLATFORMS_RESEARCH_NAME: &str = "includedPlatforms";
pub(crate) const SELECTED_POLICIES_RESEARCH_NAME: &str = "selectedCompliancePolicyIds";

/// One read-only Microsoft Graph application permission the Intune connector uses, the facts it
/// unlocks, and its licence prerequisite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = IntunePermission)]
pub struct Permission {
    pub permission: &'static str,
    pub unlocks: &'static str,
    pub licence: &'static str,
}

pub const PERMISSIONS: [Permission; 2] = [
    Permission {
        permission: MANAGED_DEVICES_READ,
        unlocks: "Managed device inventory, disk encryption status (isEncrypted), last sync time, and Windows Defender protection state (windowsProtectionState).",
        licence: INTUNE_LICENCE,
    },
    Permission {
        permission: CONFIGURATION_READ,
        unlocks: "Device compliance policies, per-device policy statuses, and per-setting compliance summaries.",
        licence: INTUNE_LICENCE,
    },
];

/// Every shipped Microsoft Intune rule identity.
pub const RULES: [RuleIdentity; 4] = [
    DISK_ENCRYPTION,
    ANTIMALWARE_POLICY,
    DEFENDER_PROTECTION_STATE,
    DEFENDER_TAMPER_PROTECTION,
];

/// Historical `@1` Microsoft Intune rule identities retained for offline portable replay.
pub const V1_RULES: [RuleIdentity; 2] = [ANTIMALWARE_POLICY_V1, DEFENDER_PROTECTION_STATE_V1];

/// Every shipped Microsoft Intune catalog rule.
pub const CATALOG: [CatalogRule; 4] = [
    CATALOG_DISK_ENCRYPTION,
    CATALOG_ANTIMALWARE_POLICY,
    CATALOG_DEFENDER_PROTECTION_STATE,
    CATALOG_DEFENDER_TAMPER_PROTECTION,
];

/// Operator parameter definitions for all four shipped Intune rules.
pub const PARAMETERS: [RuleParameters; 4] = [
    DISK_ENCRYPTION_PARAMETERS,
    ANTIMALWARE_POLICY_PARAMETERS,
    DEFENDER_PROTECTION_PARAMETERS,
    DEFENDER_TAMPER_PARAMETERS,
];

/// Offline replay judges for all shipped and historical replayable Intune rule versions.
pub const JUDGES: [Judge; 6] = [
    DISK_ENCRYPTION_JUDGE,
    ANTIMALWARE_POLICY_JUDGE,
    DEFENDER_PROTECTION_JUDGE,
    DEFENDER_TAMPER_JUDGE,
    ANTIMALWARE_POLICY_JUDGE_V1,
    DEFENDER_PROTECTION_JUDGE_V1,
];

/// Maximum whole days since a managed device last synced (or reported status) to Intune.
///
/// Unset by default: Microsoft's Intune compliance overview documents 30 days (configurable 1 to
/// 120 days) as the default compliance status validity period — recorded as the nearest provider
/// value, not a device sync limit.
pub const MAX_DAYS_SINCE_LAST_SYNC: Parameter = Parameter {
    key: "max_days_since_last_sync",
    label: "Last-sync window",
    description: "Maximum whole days since a managed device last synced or reported status to Intune before its reading is stale (insufficient evidence). Microsoft's compliance overview defaults the compliance status validity period to 30 days (1 to 120 days) as the nearest provider value, not a sync limit, so this starts unset.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

/// Ownership categories (`managedDeviceOwnerType`) included in scope. Organisation-specific, so it
/// starts unset.
pub const INCLUDED_OWNER_TYPES: Parameter = Parameter {
    key: "included_owner_types",
    label: "Owner types in scope",
    description: "Intune managedDeviceOwnerType values counted in scope: any of company, personal, or unknown.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_owner_type,
    name_hint: "company, personal, or unknown",
    ignore_case: true,
};

/// Operating system platforms counted in scope for disk encryption. Organisation-specific, so it
/// starts unset.
pub const INCLUDED_PLATFORMS: Parameter = Parameter {
    key: "included_platforms",
    label: "Platforms in scope",
    description: "Device operating system platforms counted in scope: any of windows, macos, ios, ipados, android, or linux.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_platform_setting,
    name_hint: "windows, macos, ios, ipados, android, or linux",
    ignore_case: true,
};

/// Optional list of Intune managed device IDs excluded from scope (for example lab or shared
/// devices). Unset or empty means no devices are excluded.
pub const EXCLUDED_DEVICE_IDS: Parameter = Parameter {
    key: "excluded_device_ids",
    label: "Excluded device IDs",
    description: "Optional Intune managed device IDs excluded from scope (for example lab or shared devices). Leave unset or empty to exclude none.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_intune_id,
    name_hint: "Microsoft Intune managed device ID",
    ignore_case: true,
};

/// Intune compliance policy IDs the operator selects to prove Windows anti-malware compliance.
/// Graph v1.0 does not return the full policy boolean schema on `windows10CompliancePolicy`
/// (beta only), so `@2` verifies `@odata.type == "#microsoft.graph.windows10CompliancePolicy"`
/// and at least one verified active anti-malware or antivirus setting in
/// `deviceSettingStateSummaries` alongside per-device `deviceStatuses`.
pub const SELECTED_COMPLIANCE_POLICY_IDS: Parameter = Parameter {
    key: "selected_compliance_policy_ids",
    label: "Selected anti-malware compliance policies",
    description: "Microsoft Intune Windows 10/11 compliance policy IDs (#microsoft.graph.windows10CompliancePolicy) that evaluate at least one active anti-malware or antivirus setting in deviceSettingStateSummaries (defenderEnabled, rtpEnabled, signatureOutOfDate, or antivirusRequired) and report per-device compliance statuses.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_intune_id,
    name_hint: "Microsoft Intune compliance policy ID",
    ignore_case: true,
};

/// Outcome of one device or one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneOutcome)]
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

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Resolved `test_settings::Settings` for all four shipped Intune rules in one run.
#[derive(Clone, Debug)]
pub struct RuleSettings {
    pub disk_encryption: Settings,
    pub antimalware_policy: Settings,
    pub defender_protection_state: Settings,
    pub defender_tamper_protection: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            disk_encryption: Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters),
            antimalware_policy: Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters),
            defender_protection_state: Settings::defaults(
                DEFENDER_PROTECTION_PARAMETERS.parameters,
            ),
            defender_tamper_protection: Settings::defaults(DEFENDER_TAMPER_PARAMETERS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            disk_encryption: test_settings::resolve(
                connection,
                workspace,
                &DISK_ENCRYPTION_PARAMETERS,
            )
            .await?,
            antimalware_policy: test_settings::resolve(
                connection,
                workspace,
                &ANTIMALWARE_POLICY_PARAMETERS,
            )
            .await?,
            defender_protection_state: test_settings::resolve(
                connection,
                workspace,
                &DEFENDER_PROTECTION_PARAMETERS,
            )
            .await?,
            defender_tamper_protection: test_settings::resolve(
                connection,
                workspace,
                &DEFENDER_TAMPER_PARAMETERS,
            )
            .await?,
        })
    }

    pub fn parameters(&self) -> AllParameters {
        AllParameters {
            disk_encryption: DiskEncryptionParameters::from_settings(&self.disk_encryption),
            antimalware_policy: AntimalwarePolicyParameters::from_settings(
                &self.antimalware_policy,
            ),
            defender_protection_state: DefenderProtectionParameters::from_settings(
                &self.defender_protection_state,
            ),
            defender_tamper_protection: DefenderTamperParameters::from_settings(
                &self.defender_tamper_protection,
            ),
        }
    }
}

/// The parsed operator parameters for all four Intune checks, recorded on each receipt and shown
/// on the Intune connection view.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = IntuneAllParameters)]
pub struct AllParameters {
    pub disk_encryption: DiskEncryptionParameters,
    pub antimalware_policy: AntimalwarePolicyParameters,
    pub defender_protection_state: DefenderProtectionParameters,
    #[serde(default)]
    pub defender_tamper_protection: DefenderTamperParameters,
}

impl AllParameters {
    pub fn collect_scope(&self) -> CollectScope {
        CollectScope {
            selected_policy_ids: self
                .antimalware_policy
                .selected_compliance_policy_ids
                .clone()
                .unwrap_or_default(),
            defender_included_owner_types: self
                .defender_protection_state
                .included_owner_types
                .clone(),
            defender_excluded_device_ids: self
                .defender_protection_state
                .excluded_device_ids
                .clone(),
            tamper_included_owner_types: self
                .defender_tamper_protection
                .included_owner_types
                .clone(),
            tamper_excluded_device_ids: self.defender_tamper_protection.excluded_device_ids.clone(),
        }
    }

    pub fn decided_for(&self, rule_id: &str) -> bool {
        if rule_id == DISK_ENCRYPTION.id {
            self.disk_encryption.decided()
        } else if rule_id == ANTIMALWARE_POLICY.id {
            self.antimalware_policy.decided()
        } else if rule_id == DEFENDER_PROTECTION_STATE.id {
            self.defender_protection_state.decided()
        } else if rule_id == DEFENDER_TAMPER_PROTECTION.id {
            self.defender_tamper_protection.decided()
        } else {
            false
        }
    }
}

/// Whether `resolved` decides every required operator parameter for `rule_id`.
pub fn settings_decided(rule_id: &str, resolved: &Settings) -> bool {
    if rule_id == DISK_ENCRYPTION.id {
        DiskEncryptionParameters::from_settings(resolved).decided()
    } else if rule_id == ANTIMALWARE_POLICY.id {
        AntimalwarePolicyParameters::from_settings(resolved).decided()
    } else if rule_id == DEFENDER_PROTECTION_STATE.id {
        DefenderProtectionParameters::from_settings(resolved).decided()
    } else if rule_id == DEFENDER_TAMPER_PROTECTION.id {
        DefenderTamperParameters::from_settings(resolved).decided()
    } else {
        false
    }
}

/// Returns the `RuleParameters` definition for a shipped Intune rule ID.
pub(crate) fn parameters_for(rule_id: &str) -> Option<&'static RuleParameters> {
    PARAMETERS.iter().find(|entry| entry.rule_id == rule_id)
}

/// All four checks produced from one Intune run.
#[derive(Clone, Debug)]
pub struct RunChecks {
    pub disk_encryption: CheckResult,
    pub antimalware_policy: CheckResult,
    pub defender_protection_state: CheckResult,
    pub defender_tamper_protection: CheckResult,
}

impl RunChecks {
    pub fn all(&self) -> [&CheckResult; 4] {
        [
            &self.disk_encryption,
            &self.antimalware_policy,
            &self.defender_protection_state,
            &self.defender_tamper_protection,
        ]
    }
}

/// Outcomes produced by replaying a stored [`Receipt`] offline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayOutcomes {
    pub overall: Outcome,
    pub disk_encryption: Outcome,
    pub antimalware_policy: Outcome,
    pub defender_protection_state: Outcome,
    pub defender_tamper_protection: Option<Outcome>,
}

/// The complete stored record of one Intune run: its Graph v1.0 inputs, the operator parameters
/// in force when the run ran, and the four rule assessments. Replays offline without network or
/// database access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub receipt_version: String,
    pub inputs: Snapshot,
    pub parameters: AllParameters,
    pub disk_encryption: DiskEncryptionAssessment,
    pub antimalware_policy: AntimalwarePolicyAssessment,
    pub defender_protection_state: DefenderProtectionAssessment,
    #[serde(default)]
    pub defender_tamper_protection: Option<DefenderTamperAssessment>,
}

impl Receipt {
    pub fn new(inputs: Snapshot, parameters: AllParameters) -> Self {
        let disk_encryption = disk_encryption::assess(&inputs, &parameters.disk_encryption);
        let antimalware_policy = antimalware::assess(&inputs, &parameters.antimalware_policy);
        let defender_protection_state =
            defender::assess(&inputs, &parameters.defender_protection_state);
        let defender_tamper_protection = Some(tamper_protection::assess(
            &inputs,
            &parameters.defender_tamper_protection,
        ));
        Self {
            receipt_version: RECEIPT_VERSION.to_owned(),
            inputs,
            parameters,
            disk_encryption,
            antimalware_policy,
            defender_protection_state,
            defender_tamper_protection,
        }
    }

    /// Overall roll-up outcome across all recorded Intune checks in this receipt.
    pub fn overall_outcome(&self) -> Outcome {
        overall_outcome(
            self.disk_encryption.outcome,
            self.antimalware_policy.outcome,
            self.defender_protection_state.outcome,
            self.defender_tamper_protection
                .as_ref()
                .map(|assessment| assessment.outcome),
        )
    }

    /// Whether every Microsoft Graph listing across all recorded checks finished without a provider
    /// or connection gap (an unset operator setting does not mark a run incomplete).
    pub fn coverage_complete(&self) -> bool {
        let complete = |state: CoverageState, reasons: &[CoverageReason]| {
            state == CoverageState::Complete
                || (!reasons.is_empty() && reasons.iter().all(|r| !r.is_connection_gap()))
        };
        complete(
            self.disk_encryption.coverage,
            &self.disk_encryption.coverage_reasons,
        ) && complete(
            self.antimalware_policy.coverage,
            &self.antimalware_policy.coverage_reasons,
        ) && complete(
            self.defender_protection_state.coverage,
            &self.defender_protection_state.coverage_reasons,
        ) && self
            .defender_tamper_protection
            .as_ref()
            .is_none_or(|assessment| complete(assessment.coverage, &assessment.coverage_reasons))
    }

    /// Replays the receipt offline: recomputes all recorded rule assessments solely from the stored
    /// inputs and recorded parameters. Returns `None` for an unknown receipt version.
    pub fn replay(&self) -> Option<ReplayOutcomes> {
        let (disk, antimalware, defender, tamper) = if self.receipt_version == RECEIPT_VERSION {
            (
                disk_encryption::assess(&self.inputs, &self.parameters.disk_encryption).outcome,
                antimalware::assess(&self.inputs, &self.parameters.antimalware_policy).outcome,
                defender::assess(&self.inputs, &self.parameters.defender_protection_state).outcome,
                Some(
                    tamper_protection::assess(
                        &self.inputs,
                        &self.parameters.defender_tamper_protection,
                    )
                    .outcome,
                ),
            )
        } else if self.receipt_version == RECEIPT_V2_VERSION {
            (
                disk_encryption::assess(&self.inputs, &self.parameters.disk_encryption).outcome,
                antimalware::assess(&self.inputs, &self.parameters.antimalware_policy).outcome,
                defender::assess(&self.inputs, &self.parameters.defender_protection_state).outcome,
                None,
            )
        } else if self.receipt_version == RECEIPT_V1_VERSION {
            (
                disk_encryption::assess(&self.inputs, &self.parameters.disk_encryption).outcome,
                antimalware::assess_v1(&self.inputs, &self.parameters.antimalware_policy).outcome,
                defender::assess_v1(&self.inputs, &self.parameters.defender_protection_state)
                    .outcome,
                None,
            )
        } else {
            return None;
        };
        Some(ReplayOutcomes {
            overall: overall_outcome(disk, antimalware, defender, tamper),
            disk_encryption: disk,
            antimalware_policy: antimalware,
            defender_protection_state: defender,
            defender_tamper_protection: tamper,
        })
    }
}

pub(crate) fn overall_outcome(
    disk: Outcome,
    antimalware: Outcome,
    defender: Outcome,
    tamper: Option<Outcome>,
) -> Outcome {
    if matches!(disk, Outcome::Failed)
        || matches!(antimalware, Outcome::Failed)
        || matches!(defender, Outcome::Failed)
        || matches!(tamper, Some(Outcome::Failed))
    {
        Outcome::Failed
    } else if matches!(disk, Outcome::Passed)
        && matches!(antimalware, Outcome::Passed)
        && matches!(defender, Outcome::Passed)
        && tamper.is_none_or(|outcome| matches!(outcome, Outcome::Passed))
    {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    }
}

/// Builds all four `CheckResult` records for one run, each carrying its recorded settings and
/// judged inputs for offline portable-export verification.
pub fn results(
    workspace: &str,
    receipt: &Receipt,
    settings: &RuleSettings,
    started_at: DateTime<Utc>,
) -> RunChecks {
    let fallback_tamper;
    let tamper_assessment = match &receipt.defender_tamper_protection {
        Some(assessment) => assessment,
        None => {
            fallback_tamper = tamper_protection::assess(
                &receipt.inputs,
                &DefenderTamperParameters::from_settings(&settings.defender_tamper_protection),
            );
            &fallback_tamper
        }
    };
    RunChecks {
        disk_encryption: disk_encryption::result(
            workspace,
            &receipt.inputs,
            &receipt.disk_encryption,
            &settings.disk_encryption,
            started_at,
        ),
        antimalware_policy: antimalware::result(
            workspace,
            &receipt.inputs,
            &receipt.antimalware_policy,
            &settings.antimalware_policy,
            started_at,
        ),
        defender_protection_state: defender::result(
            workspace,
            &receipt.inputs,
            &receipt.defender_protection_state,
            &settings.defender_protection_state,
            started_at,
        ),
        defender_tamper_protection: tamper_protection::result(
            workspace,
            &receipt.inputs,
            tamper_assessment,
            &settings.defender_tamper_protection,
            started_at,
        ),
    }
}

/// Whether each Intune application permission was accepted by Microsoft Graph in `inputs`.
/// `Some(true)` when at least one endpoint needing that permission succeeded; `Some(false)` when
/// Microsoft Graph returned HTTP 403 for it; `None` when the run could not sign in or failed
/// before Graph answered on permissions.
pub(crate) fn granted_permissions(inputs: &Snapshot) -> [(&'static str, Option<bool>); 2] {
    let managed = if inputs
        .missing_permissions
        .iter()
        .any(|perm| perm == MANAGED_DEVICES_READ)
    {
        Some(false)
    } else if inputs.managed_devices_error.is_none() || !inputs.managed_devices.is_empty() {
        Some(true)
    } else {
        None
    };

    let config = if inputs
        .missing_permissions
        .iter()
        .any(|perm| perm == CONFIGURATION_READ)
    {
        Some(false)
    } else if inputs.compliance_policies_error.is_none() || !inputs.compliance_policies.is_empty() {
        Some(true)
    } else {
        None
    };

    [
        (MANAGED_DEVICES_READ, managed),
        (CONFIGURATION_READ, config),
    ]
}

/// Normalizes a list of IDs into sorted, deduplicated lowercase form.
pub(crate) fn normalized_ids(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Returns `true` when `timestamp` is not in the future relative to `observed_at` and falls
/// within `window_days` whole days of `observed_at`.
pub(crate) fn is_within_window(
    timestamp: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    window_days: u16,
) -> bool {
    let Some(window) = Duration::try_days(i64::from(window_days)) else {
        return false;
    };
    timestamp <= observed_at && observed_at - timestamp <= window
}

pub(crate) fn checked_increment(count: &mut u32) -> bool {
    match count.checked_add(1) {
        Some(next) => {
            *count = next;
            true
        }
        None => false,
    }
}

/// Human-readable error observation classifying 401 vs 403 (naming the specific permission) vs
/// 429 (citing Microsoft's stated throttling limits) vs failed page vs transient source failure.
pub(crate) fn source_error_observation(
    key: String,
    endpoint: &str,
    permission: &str,
    error: SourceError,
    observed_at: DateTime<Utc>,
) -> Observation {
    let (label, detail) = match error {
        SourceError::ExpiredCredential => (
            "Credential rejected or expired",
            format!(
                "Microsoft Graph rejected the Intune app credential when reading {endpoint} (HTTP 401 or expired/invalid token). Rotate or renew the app secret or certificate; this is an authentication failure, not a missing permission."
            ),
        ),
        SourceError::MissingPermission => (
            "Permission missing",
            format!(
                "Microsoft Graph refused {endpoint} (HTTP 403). Grant application permission {permission} with tenant admin consent and confirm an active standalone Intune licence ({INTUNE_LICENCE})."
            ),
        ),
        SourceError::RateLimited => (
            "Rate limited by Microsoft Graph",
            format!(
                "Microsoft Graph returned HTTP 429 Too Many Requests when reading {endpoint}. Microsoft states limits of {MANAGED_DEVICES_TENANT_LIMIT_PER_20S} requests per {THROTTLING_WINDOW_SECONDS}s per tenant ({MANAGED_DEVICES_APP_LIMIT_PER_20S} per app) for managedDevices and {OTHER_INTUNE_TENANT_LIMIT_PER_20S} per tenant ({OTHER_INTUNE_APP_LIMIT_PER_20S} per app) for other Intune groups."
            ),
        ),
        SourceError::FailedPage => (
            "Listing incomplete (failed page)",
            format!(
                "The paginated Microsoft Graph listing for {endpoint} stopped before its last page or returned an invalid @odata.nextLink, so coverage is incomplete."
            ),
        ),
        SourceError::Unavailable => (
            "Microsoft Graph unavailable",
            format!(
                "Microsoft Graph could not be reached or returned an unexpected response when reading {endpoint}."
            ),
        ),
        SourceError::ResponseTooLarge => (
            "Response exceeded size limit",
            format!(
                "Reading {endpoint} stopped because {}.",
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            ),
        ),
        SourceError::DeadlineExceeded => (
            "Run deadline reached",
            format!(
                "The collection run reached its lease deadline before finishing {endpoint}; remaining reads were skipped with partial coverage."
            ),
        ),
    };
    Observation {
        key,
        label: label.to_owned(),
        detail,
        source: SOURCE.to_owned(),
        observed_at,
    }
}

/// Per-rule summary of `windowsProtectionState` read errors scoped to one Defender rule's
/// in-scope devices (or falling back to the snapshot-level error when no per-device error map was
/// recorded).
pub(super) struct ScopedProtectionErrors<'a> {
    pub(super) primary: Option<SourceError>,
    pub(super) reasons: Vec<CoverageReason>,
    pub(super) device_ids: Vec<&'a str>,
}

fn error_rank(error: SourceError) -> u8 {
    match error {
        SourceError::ExpiredCredential => 0,
        SourceError::MissingPermission => 1,
        SourceError::RateLimited => 2,
        SourceError::DeadlineExceeded => 3,
        SourceError::Unavailable | SourceError::ResponseTooLarge => 4,
        SourceError::FailedPage => 5,
    }
}

/// Filters `inputs.protection_state_errors` to devices in one Defender rule's scope.
///
/// When `inputs.protection_state_errors` is empty (legacy `@1`/`@2` receipts or a `managedDevices`
/// deadline cutoff with zero devices read), falls back to the snapshot-level
/// `inputs.protection_states_error`. When per-device errors exist and `included_owners` is `None`
/// or empty, no per-device error is attributed to this rule (matching
/// `CollectScope::in_rule_scope`).
pub(super) fn scoped_protection_state_errors<'a>(
    inputs: &'a Snapshot,
    included_owners: Option<&[OwnerType]>,
    in_scope_ids: &BTreeSet<&str>,
) -> ScopedProtectionErrors<'a> {
    if inputs.protection_state_errors.is_empty() {
        return match inputs.protection_states_error {
            Some(error) => ScopedProtectionErrors {
                primary: Some(error),
                reasons: vec![error.coverage_reason()],
                device_ids: Vec::new(),
            },
            None => ScopedProtectionErrors {
                primary: None,
                reasons: Vec::new(),
                device_ids: Vec::new(),
            },
        };
    }
    if included_owners.is_none_or(|owners| owners.is_empty()) {
        return ScopedProtectionErrors {
            primary: None,
            reasons: Vec::new(),
            device_ids: Vec::new(),
        };
    }
    let mut primary: Option<SourceError> = None;
    let mut reasons = BTreeSet::new();
    let mut device_ids = Vec::new();
    for (device_id, error) in &inputs.protection_state_errors {
        if !in_scope_ids.contains(device_id.as_str()) {
            continue;
        }
        device_ids.push(device_id.as_str());
        reasons.insert(error.coverage_reason());
        if primary.is_none_or(|current| error_rank(*error) < error_rank(current)) {
            primary = Some(*error);
        }
    }
    ScopedProtectionErrors {
        primary,
        reasons: reasons.into_iter().collect(),
        device_ids,
    }
}

/// Builds the `source-windows-protection-state` observation for one Defender rule's scoped
/// protection-state errors, or `None` when no error applies to that rule's in-scope devices.
pub(super) fn protection_state_error_observation(
    scoped: &ScopedProtectionErrors<'_>,
    finished_at: DateTime<Utc>,
) -> Option<Observation> {
    let error = scoped.primary?;
    let endpoint = if scoped.device_ids.is_empty() {
        "GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState".to_owned()
    } else {
        let total = scoped.device_ids.len();
        let sample = &scoped.device_ids[..total.min(5)];
        let suffix = if total > sample.len() {
            format!(", and {} more", total - sample.len())
        } else {
            String::new()
        };
        format!(
            "GET /v1.0/deviceManagement/managedDevices/{{id}}/windowsProtectionState ({total} device(s) not read: {}{suffix})",
            sample.join(", ")
        )
    };
    Some(source_error_observation(
        "source-windows-protection-state".to_owned(),
        &endpoint,
        MANAGED_DEVICES_READ,
        error,
        finished_at,
    ))
}

pub(crate) fn missing_parameter_observation(
    research_name: &str,
    observed_at: DateTime<Utc>,
) -> Observation {
    let extra = if research_name == MAX_DAYS_SINCE_LAST_SYNC_RESEARCH_NAME {
        format!(
            " Microsoft's compliance overview defaults the compliance status validity period to {INTUNE_COMPLIANCE_VALIDITY_DEFAULT_DAYS} days (configurable {INTUNE_COMPLIANCE_VALIDITY_MIN_DAYS} to {INTUNE_COMPLIANCE_VALIDITY_MAX_DAYS} days) as the nearest provider value, not a sync limit."
        )
    } else {
        String::new()
    };
    Observation {
        key: format!("parameter-{research_name}"),
        label: "Parameter not set".to_owned(),
        detail: format!(
            "The operator parameter {research_name} is not set on this test's Settings page, so the check cannot pass.{extra}"
        ),
        source: SETTINGS_SOURCE.to_owned(),
        observed_at,
    }
}

/// Name every failed device from the full assessment, even when observations were shortened.
fn with_failed_devices<'a>(
    workspace: &str,
    result: CheckResult,
    complete: bool,
    devices: impl Iterator<Item = (&'a str, Option<&'a str>, Option<Outcome>)>,
) -> CheckResult {
    if !complete || result.outcome() != ContractOutcome::Failed {
        return result;
    }
    let mut resources = Vec::new();
    for (id, name, outcome) in devices {
        match outcome {
            Some(Outcome::Passed) => continue,
            Some(Outcome::Failed) if valid_intune_id(id) && id == id.trim() => {
                resources.push(FailingResource::named_or_id(
                    format!("device/{id}"),
                    name,
                    id,
                ));
            }
            _ => return result,
        }
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(Some(resources)))
}

/// Keeps the largest prefix of `device_observations` whose portable export fits within
/// `portable::MAX_BYTES`, appending a summary observation when any devices are omitted.
pub(crate) fn fit_check_result(
    workspace: &str,
    device_count: usize,
    build: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = build(device_count);
    if device_count == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, device_count);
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

const NIL_GUID: &str = "00000000-0000-0000-0000-000000000000";

/// The shared device roster one Intune run read: every standalone Intune-managed non-personal
/// device from `GET /v1.0/deviceManagement/managedDevices`, complete only when the device listing
/// read in full and every non-ConfigMgr device stated a recognized `managedDeviceOwnerType`.
///
/// Hybrid Configuration Manager (SCCM) devices, personal (BYOD) devices, and recognized
/// non-computer Intune device types (such as Windows Phone, HoloLens, tvOS, watchOS, and visionOS)
/// are left out of the corporate roster; ChromeOS, iOS, iPadOS, and Android stay tagged with their
/// non-computer platform so EDR checks ignore them, while blank or unrecognized operating systems
/// keep [`device_roster::Platform::Other`] so EDR checks fail closed instead of skipping them.
/// A roster read in part lists no devices; the receipt keeps what was read.
pub fn device_roster(inputs: &Snapshot) -> device_roster::Roster {
    let incomplete = || device_roster::Roster {
        as_of: inputs.observed_at,
        complete: false,
        devices: Vec::new(),
    };
    if inputs.managed_devices_error.is_some() {
        return incomplete();
    }
    let mut devices = Vec::new();
    for device in &inputs.managed_devices {
        if is_config_manager_agent(device.management_agent.as_deref()) {
            continue;
        }
        let owner = device
            .managed_device_owner_type
            .as_deref()
            .and_then(OwnerType::parse);
        match owner {
            Some(OwnerType::Personal) => continue,
            Some(OwnerType::Company | OwnerType::Unknown) => {}
            None => return incomplete(),
        }
        let platform = match classify_graph_os(device.operating_system.as_deref()) {
            GraphOs::Platform(IntunePlatform::Windows) => device_roster::Platform::Windows,
            GraphOs::Platform(IntunePlatform::Macos) => device_roster::Platform::Macos,
            GraphOs::Platform(IntunePlatform::Linux) => device_roster::Platform::Linux,
            GraphOs::Platform(IntunePlatform::Ios) => device_roster::Platform::Ios,
            GraphOs::Platform(IntunePlatform::Ipados) => device_roster::Platform::Ipados,
            GraphOs::Platform(IntunePlatform::Android) => device_roster::Platform::Android,
            GraphOs::OtherRecognized("chromeos") => device_roster::Platform::Chromeos,
            GraphOs::OtherRecognized(_) => continue,
            GraphOs::Unknown => device_roster::Platform::Other,
        };
        let entra_device_id = device
            .azure_ad_device_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty() && !id.eq_ignore_ascii_case(NIL_GUID))
            .map(str::to_owned);
        devices.push(device_roster::Device {
            id: device.id.clone(),
            serial_number: device.serial_number.clone(),
            hostname: device.device_name.clone(),
            entra_device_id,
            platform,
            source_platform: device.operating_system.clone(),
        });
    }
    devices.sort_by(|a, b| a.id.cmp(&b.id));
    device_roster::Roster {
        as_of: inputs.observed_at,
        complete: true,
        devices,
    }
}

/// The settings a compliance policy can ask for on a platform, or the Defender check can decide.
/// Without such a policy a setting is still one the team can have reported.
fn reportable_settings(operating_system: Option<&str>) -> Vec<Setting> {
    match classify_graph_os(operating_system) {
        GraphOs::Platform(IntunePlatform::Windows) => {
            vec![Setting::ScreenLock, Setting::Firewall, Setting::Antivirus]
        }
        GraphOs::Platform(IntunePlatform::Macos) => vec![Setting::ScreenLock, Setting::Firewall],
        GraphOs::Platform(
            IntunePlatform::Ios | IntunePlatform::Ipados | IntunePlatform::Android,
        ) => vec![Setting::ScreenLock],
        _ => Vec::new(),
    }
}

/// Whether a Microsoft Graph date is year 1 (`0001-01-01T00:00:00Z`), which stands for "never".
fn never(date: DateTime<Utc>) -> bool {
    date.year() == 1
}

/// What the Intune run read about each managed device of [`device_roster`]: its primary user,
/// encryption, OS version and last sync, what its compliance policies say about its screen lock,
/// firewall and antivirus, and the Microsoft Defender check's verdict where that check decides it.
/// The antivirus is not met as soon as a policy or that check says so, and met only when neither of
/// them was asked without an answer.
pub fn device_postures(receipt: &Receipt) -> Vec<device_roster::DevicePosture> {
    let verdicts: BTreeMap<&str, DiskEncryptionStanding> = receipt
        .disk_encryption
        .devices
        .iter()
        .map(|device| (device.id.as_str(), device.standing))
        .collect();
    let defender: BTreeMap<&str, &DefenderDeviceResult> = receipt
        .defender_protection_state
        .devices
        .iter()
        .map(|device| (device.id.as_str(), device))
        .collect();
    let days = receipt
        .parameters
        .disk_encryption
        .max_days_since_last_sync
        .map(u32::from);
    receipt
        .inputs
        .managed_devices
        .iter()
        .map(|device| {
            let stated = receipt
                .inputs
                .compliance_settings
                .get(&device.id.to_ascii_lowercase())
                .copied()
                .unwrap_or_default();
            let observed_at = receipt.inputs.observed_at;
            let synced = device.last_sync_date_time;
            let current = Some(stated)
                .filter(|_| device_roster::reported_within(synced, observed_at, days))
                .unwrap_or_default();
            let policies_outdated = device_roster::reported_before(synced, observed_at, days)
                && !synced.is_some_and(never);
            let defender = defender.get(device.id.as_str());
            let defender_outdated = defender.is_some_and(|check| {
                check.standing == DefenderStanding::ReportStale
                    && check
                        .last_reported_date_time
                        .is_some_and(|reported| reported <= observed_at && !never(reported))
            });
            // No report at all (HTTP 404) means Defender is not the antivirus here; a read that
            // failed or a report that decides nothing leaves the answer open.
            let defender_unknown = defender.is_some_and(|check| match check.standing {
                DefenderStanding::ProtectionStateMissing => receipt
                    .inputs
                    .protection_state_errors
                    .contains_key(&device.id),
                DefenderStanding::ProtectionFieldsUnknown
                | DefenderStanding::ReportStale
                | DefenderStanding::OwnerTypeUnknown
                | DefenderStanding::PlatformUnknown => true,
                DefenderStanding::Protected
                | DefenderStanding::ProtectionOff
                | DefenderStanding::NotDecided
                | DefenderStanding::OutOfScope => false,
            });
            let policy_unknown = stated.antivirus_unknown
                || (stated.antivirus.is_some() && current.antivirus.is_none());
            let antivirus = device_roster::stricter(
                match defender.and_then(|check| check.standing.outcome()) {
                    Some(Outcome::Passed) => Some(true),
                    Some(Outcome::Failed) => Some(false),
                    _ => None,
                },
                current.antivirus,
            )
            .filter(|met| !met || !(defender_unknown || policy_unknown));
            // Only a value the policies stated waits for the window: filling it in would not help a
            // setting no policy asks for.
            let waits = |stated: Option<bool>| days.is_none() && stated.is_some();
            let defender_waits =
                defender.is_some_and(|check| check.standing == DefenderStanding::NotDecided);
            let reportable = reportable_settings(device.operating_system.as_deref());
            // Intune reports no antivirus of a Mac or a phone, whatever the settings leave out.
            let defender_leaves_out = reportable.contains(&Setting::Antivirus)
                && defender.is_some_and(|check| check.standing == DefenderStanding::OutOfScope)
                && defender::left_out_by_settings(
                    device,
                    &receipt.parameters.defender_protection_state,
                );
            device_roster::DevicePosture {
                device_id: device.id.clone(),
                user_email: device.user_principal_name.clone(),
                disk_encrypted: match verdicts.get(device.id.as_str()) {
                    Some(DiskEncryptionStanding::Encrypted) => Some(true),
                    Some(DiskEncryptionStanding::NotEncrypted) => Some(false),
                    _ => None,
                },
                screen_lock: current.screen_lock,
                firewall: current.firewall,
                antivirus,
                reportable,
                outdated: [
                    (policies_outdated && stated.screen_lock.is_some())
                        .then_some(Setting::ScreenLock),
                    (policies_outdated && stated.firewall.is_some()).then_some(Setting::Firewall),
                    (antivirus.is_none()
                        && (defender_outdated
                            || (policies_outdated && stated.antivirus.is_some())))
                    .then_some(Setting::Antivirus),
                ]
                .into_iter()
                .flatten()
                .collect(),
                needs_setup: [
                    waits(stated.screen_lock).then_some(Setting::ScreenLock),
                    waits(stated.firewall).then_some(Setting::Firewall),
                    (antivirus.is_none() && (waits(stated.antivirus) || defender_waits))
                        .then_some(Setting::Antivirus),
                ]
                .into_iter()
                .flatten()
                .collect(),
                left_out: (antivirus.is_none() && defender_leaves_out && !policy_unknown)
                    .then_some(Setting::Antivirus)
                    .into_iter()
                    .collect(),
                os_version: device.os_version.clone(),
                last_seen_at: device.last_sync_date_time,
            }
        })
        .collect()
}
