//! Tenable Vulnerability Management compliance rules as pure functions of what one run observed.
//!
//! Ships two rules:
//! - `tenable-vm.assets-scanned@1`: Every in-scope host, network, container, and cloud asset is
//!   known to Tenable VM and was scanned within `scan_window_days`.
//! - `tenable-vm.critical-high-within-sla@1`: Every in-scope asset has a recent Tenable VM scan
//!   and no open critical or high vulnerability finding (unless accepted or marked false positive
//!   in Open Compliance) stays open longer than `critical_days` or `high_days`.
//!
//! Every run stores a full [`Receipt`] (holding zero API keys, secret paths, or raw plugin output
//! blobs) that replays offline via [`Receipt::replay`], and every recorded check embeds fixed-size
//! judged summaries so portable connector-check bundles fit within [`portable::MAX_BYTES`] (64 KiB)
//! and replay offline via [`portable::Bundle::replay_judged`].

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    Failure,
    model::{
        Inputs, PERM_ASSETS_AND_VULNS, PERM_SCANS_VIEW, SCANNED_PERMISSIONS, SLA_PERMISSIONS,
        ScannedParameters, SlaParameters, SourceError, TenableAsset, TenableFinding,
        TenableSeverity, TenableVmParameters, VulnerabilityDisposition, finding_external_key,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome as ContractOutcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        rebuilt_coverage,
    },
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings,
    },
    vulnerability_feed::FeedFinding,
};

pub(crate) const SOURCE: &str = "Tenable Vulnerability Management API";
pub(crate) const COLLECTOR_VERSION: &str = "tenable-vm-collector@1";

/// Maximum length of one asset identifier entry in `in_scope_assets`.
const MAX_ASSET_ENTRY_LEN: usize = 256;

/// Maximum references emitted per finding to the vulnerabilities register.
const MAX_FEED_REFERENCES: usize = 30;

pub const SCANNED_RULE_ID: &str = "tenable-vm.assets-scanned";
pub const SCANNED_RULE_VERSION: &str = "tenable-vm.assets-scanned@1";

pub const SLA_RULE_ID: &str = "tenable-vm.critical-high-within-sla";
pub const SLA_RULE_VERSION: &str = "tenable-vm.critical-high-within-sla@1";

pub const SCANNED_RULE: RuleIdentity = RuleIdentity {
    id: SCANNED_RULE_ID,
    version: SCANNED_RULE_VERSION,
    provider: Provider::TenableVm,
    permissions: &SCANNED_PERMISSIONS,
    check_prefix: "tenable-vm-scanned",
    record_addressed: true,
    title: "In-scope assets recently scanned by Tenable VM",
    statement: "Every in-scope host, network, container, or cloud asset is present in Tenable Vulnerability Management and was scanned within the operator's scan window.",
};

pub const SLA_RULE: RuleIdentity = RuleIdentity {
    id: SLA_RULE_ID,
    version: SLA_RULE_VERSION,
    provider: Provider::TenableVm,
    permissions: &SLA_PERMISSIONS,
    check_prefix: "tenable-vm-sla",
    record_addressed: true,
    title: "Critical and high Tenable VM findings fixed within deadline",
    statement: "Every in-scope asset has a recent Tenable Vulnerability Management scan and no open critical or high finding (unless accepted or marked false positive in Open Compliance) stays open longer than the operator's remediation deadline.",
};

pub const RULES: [RuleIdentity; 2] = [SCANNED_RULE, SLA_RULE];

pub const SCANNED_CATALOG: CatalogRule = CatalogRule {
    rule: SCANNED_RULE,
    resource_scope: "In-scope hosts, network devices, containers, and cloud assets from operator test settings or all assets discovered in Tenable Vulnerability Management.",
    how_to_fix: "Ensure every in-scope asset is onboarded to Tenable VM (via network scan, Nessus Agent, or cloud/container connector) and completes a vulnerability scan within your scan freshness window. When evidence is insufficient, grant the API user Basic [16] with Can View on All Assets (or Administrator [64] for FedRAMP GovCloud asset exports) and Can View [16] on Scans, set the Scan freshness window on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: SCANNED_RULE_VERSION,
        checks: "Checks that every in-scope asset is present in Tenable VM and was scanned within the operator's freshness window. Exports asset inventory via POST /assets/v2/export and reads supplemental scan definitions via GET /scans.",
        passes_when: "Asset export completed cleanly with at least one asset in scope, scan_window_days is set, and every in-scope asset was scanned within scan_window_days.",
        fails_when: "Complete asset export proves at least one in-scope asset is missing from Tenable VM, has never been scanned (no scan timestamp), or was last scanned more than scan_window_days ago.",
        insufficient_when: "Either API key file is unreadable, Tenable VM refused credentials (HTTP 401), asset export permission is missing (HTTP 403), requests were rate-limited (HTTP 429), the export failed/cancelled or exceeded chunk limits, zero assets are in scope, or scan_window_days is unset with no asset already proven never scanned or missing.",
        ..RuleVersion::BASE
    }],
};

pub const SLA_CATALOG: CatalogRule = CatalogRule {
    rule: SLA_RULE,
    resource_scope: "Open and reopened critical and high vulnerability findings across every in-scope Tenable VM asset, excluding only findings with an active Open Compliance disposition (unexpired accepted or false positive).",
    how_to_fix: "Remediate every overdue critical or high Tenable VM finding (or record an approved risk acceptance or false-positive disposition in Open Compliance's vulnerabilities register), and ensure every in-scope asset completes a scan within your scan freshness window. When evidence is insufficient, grant Basic [16] with Can View on All Assets (Administrator [64] on FedRAMP GovCloud for asset exports), set the Scan freshness window and critical/high remediation deadlines on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: SLA_RULE_VERSION,
        checks: "Checks that every in-scope asset has a recent Tenable VM scan and no open or reopened critical or high vulnerability without an active Open Compliance disposition stays open longer than critical_days or high_days. Exports assets via POST /assets/v2/export and vulnerabilities via POST /vulns/export.",
        passes_when: "Both asset and vulnerability exports completed cleanly, every in-scope asset was scanned within scan_window_days, and zero open critical or high findings without an active Open Compliance disposition exceed critical_days or high_days.",
        fails_when: "At least one open or reopened critical or high finding on an in-scope asset (without an active Open Compliance accepted or false-positive disposition) has been open longer than critical_days or high_days, even when asset export coverage is partial or another asset has a stale scan.",
        insufficient_when: "Either API key file is unreadable, Tenable VM refused credentials (HTTP 401), export permission is missing (HTTP 403), requests were rate-limited (HTTP 429), an export job failed or exceeded chunk limits, an open critical or high finding lacks first_found, any in-scope asset is missing, never scanned, or stale, scan_window_days is unset, or an open critical or high finding exists while its remediation deadline is unset.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 2] = [SCANNED_CATALOG, SLA_CATALOG];

/// Validates one entry of `in_scope_assets`: trimmed non-empty, at most 256 characters, and no
/// control characters.
pub(crate) fn valid_in_scope_asset(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= MAX_ASSET_ENTRY_LEN
        && !trimmed.chars().any(char::is_control)
}

pub const SCAN_WINDOW_DAYS: Parameter = Parameter {
    key: "scan_window_days",
    label: "Scan freshness window",
    description: "The most whole days since an in-scope asset was last scanned in Tenable VM before its scan coverage is treated as stale.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const CRITICAL_DAYS: Parameter = Parameter {
    key: "critical_days",
    label: "Days to fix a critical finding",
    description: "How many whole days an open critical Tenable VM finding (unless accepted or marked false positive in Open Compliance) may stay open from first_found to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const HIGH_DAYS: Parameter = Parameter {
    key: "high_days",
    label: "Days to fix a high finding",
    description: "How many whole days an open high Tenable VM finding (unless accepted or marked false positive in Open Compliance) may stay open from first_found to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const IN_SCOPE_ASSETS: Parameter = Parameter {
    key: "in_scope_assets",
    label: "In-scope assets",
    description: "Optional hostnames, FQDNs, IPv4/IPv6 addresses, or Tenable asset UUIDs required to be scanned. When unset or confirmed empty, every asset discovered in Tenable VM is evaluated.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_in_scope_asset,
    name_hint: "FQDN, hostname, IP address, or Tenable asset UUID (for example prod-web-01.corp.example)",
    ignore_case: true,
};

pub const SCANNED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SCANNED_RULE.id,
    parameters: &[SCAN_WINDOW_DAYS, IN_SCOPE_ASSETS],
};

pub const SLA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SLA_RULE.id,
    parameters: &[CRITICAL_DAYS, HIGH_DAYS, SCAN_WINDOW_DAYS, IN_SCOPE_ASSETS],
};

pub const PARAMETERS: [RuleParameters; 2] = [SCANNED_PARAMETERS, SLA_PARAMETERS];

const POSITIVE_DAYS_INPUT: ParameterInput = ParameterInput {
    control: Control::Days,
    bounds: Some(Bounds {
        min: 1,
        max: Some(MAX_DAYS as u32),
    }),
    options: &[],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: SCANNED_RULE.id,
        key: SCAN_WINDOW_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: SLA_RULE.id,
        key: CRITICAL_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: SLA_RULE.id,
        key: HIGH_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: SLA_RULE.id,
        key: SCAN_WINDOW_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
];

pub const SCANNED_JUDGE: Judge = Judge {
    rule_id: SCANNED_RULE.id,
    rule_version: SCANNED_RULE.version,
    judge: judge_scanned,
};

pub const SLA_JUDGE: Judge = Judge {
    rule_id: SLA_RULE.id,
    rule_version: SLA_RULE.version,
    judge: judge_sla,
};

pub const JUDGES: [Judge; 2] = [SCANNED_JUDGE, SLA_JUDGE];

/// Normalizes operator-supplied `in_scope_assets` entries into deterministic, deduplicated,
/// sorted lowercase identifiers.
pub fn normalize_asset_overrides(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|raw| valid_in_scope_asset(raw))
        .map(|raw| raw.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Resolved `test_settings::Settings` for both Tenable VM rules in one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSettings {
    pub scanned: Settings,
    pub sla: Settings,
}

impl RuleSettings {
    pub fn defaults() -> Self {
        Self {
            scanned: Settings::defaults(SCANNED_PARAMETERS.parameters),
            sla: Settings::defaults(SLA_PARAMETERS.parameters),
        }
    }

    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            scanned: test_settings::resolve(connection, workspace, &SCANNED_PARAMETERS).await?,
            sla: test_settings::resolve(connection, workspace, &SLA_PARAMETERS).await?,
        })
    }

    /// Converts resolved settings into the normalized receipt [`TenableVmParameters`].
    pub fn parameters(&self) -> TenableVmParameters {
        TenableVmParameters {
            scanned: ScannedParameters {
                scan_window_days: self.scanned.days(SCAN_WINDOW_DAYS.key),
                in_scope_assets: normalize_asset_overrides(
                    &self.scanned.names(IN_SCOPE_ASSETS.key).unwrap_or_default(),
                ),
            },
            sla: SlaParameters {
                critical_days: self.sla.days(CRITICAL_DAYS.key),
                high_days: self.sla.days(HIGH_DAYS.key),
                scan_window_days: self.sla.days(SCAN_WINDOW_DAYS.key),
                in_scope_assets: normalize_asset_overrides(
                    &self.sla.names(IN_SCOPE_ASSETS.key).unwrap_or_default(),
                ),
            },
        }
    }
}

/// Check outcome recorded on a Tenable VM assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
}

impl Outcome {
    pub const fn contract(self) -> ContractOutcome {
        match self {
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

/// Where a Tenable VM rule's in-scope asset list came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmScopeSource)]
pub enum ScopeSource {
    Parameter,
    TenableAssets,
}

/// Scan coverage status established for one in-scope asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmAssetScanStatus)]
pub enum AssetScanStatus {
    Recent,
    Stale,
    NeverScanned,
    MissingFromScanner,
    NotDecided,
}

impl AssetScanStatus {
    pub const fn outcome(self) -> Outcome {
        match self {
            Self::Recent => Outcome::Passed,
            Self::Stale | Self::NeverScanned | Self::MissingFromScanner => Outcome::Failed,
            Self::NotDecided => Outcome::InsufficientEvidence,
        }
    }
}

/// Summary of configured Tenable VM scans read from `GET /scans`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmScansSummary)]
pub struct ScansSummary {
    pub configured_scans: u32,
    pub completed_scans: u32,
    pub internal_or_agent_scans: u32,
    pub external_or_remote_scans: u32,
    #[schema(required = true)]
    pub latest_scan_at: Option<DateTime<Utc>>,
}

/// Per-asset scan coverage and vulnerability posture exposed in the assessment and connection API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmAssetStatus)]
pub struct AssetStatus {
    pub id: String,
    pub name: String,
    pub asset_types: Vec<String>,
    pub operating_systems: Vec<String>,
    pub sources: Vec<String>,
    #[schema(required = true)]
    pub last_scan_at: Option<DateTime<Utc>>,
    pub scan_status: AssetScanStatus,
    pub open_critical: u32,
    pub open_high: u32,
    pub open_medium: u32,
    pub open_low: u32,
    pub overdue_critical: u32,
    pub overdue_high: u32,
    #[schema(required = true)]
    pub oldest_open_critical_days: Option<u32>,
    #[schema(required = true)]
    pub oldest_open_high_days: Option<u32>,
    pub fixed_count: u32,
    #[schema(required = true)]
    pub latest_closure_at: Option<DateTime<Utc>>,
    pub outcome: Outcome,
    pub reason: String,
}

/// Assessment of Rule 1 (`tenable-vm.assets-scanned@1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmScannedAssessment)]
pub struct ScannedAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub scope_source: ScopeSource,
    pub in_scope_assets: u32,
    pub recently_scanned: u32,
    pub stale_assets: u32,
    pub never_scanned: u32,
    pub missing_from_scanner: u32,
    pub not_decided: u32,
    pub scans_summary: ScansSummary,
    pub assets: Vec<AssetStatus>,
}

/// SLA standing for one open critical or high Tenable VM finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TenableVmFindingStatus)]
pub enum FindingStatus {
    PastDeadline,
    MissingFirstFound,
    DeadlineUnset,
    WithinDeadline,
    Accepted,
    FalsePositive,
}

/// One open critical or high Tenable VM finding on an in-scope asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmFindingSummary)]
pub struct FindingSummary {
    pub external_key: String,
    pub asset_id: String,
    pub asset_name: String,
    pub identifier: String,
    pub plugin_id: u64,
    pub cves: Vec<String>,
    pub title: String,
    pub severity: TenableSeverity,
    #[schema(required = true)]
    pub first_found: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub age_days: Option<u32>,
    #[schema(required = true)]
    pub deadline_days: Option<u16>,
    pub status: FindingStatus,
    pub ignored_upstream: bool,
    #[schema(required = true)]
    pub cvss3_score_tenths: Option<i16>,
    #[schema(required = true)]
    pub vpr_score_tenths: Option<i16>,
}

/// Assessment of Rule 2 (`tenable-vm.critical-high-within-sla@1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TenableVmSlaAssessment)]
pub struct SlaAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub scope_source: ScopeSource,
    pub in_scope_assets: u32,
    pub recently_scanned_assets: u32,
    pub open_critical: u32,
    pub open_high: u32,
    pub open_medium: u32,
    pub open_low: u32,
    pub overdue_critical: u32,
    pub overdue_high: u32,
    pub missing_first_found_count: u32,
    pub disposed_count: u32,
    pub fixed_count: u32,
    pub open_findings: Vec<FindingSummary>,
}

/// Stored receipt of one Tenable VM collection run. Holds all observed domain inputs (never API
/// keys, secret paths, or raw plugin output blobs) and both rule assessments, and replays
/// deterministically offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub scanned_rule_version: String,
    pub sla_rule_version: String,
    pub inputs: Inputs,
    pub scanned: ScannedAssessment,
    pub sla: SlaAssessment,
}

/// One-pass evaluation of both Tenable VM compliance rules, retaining the compact judged payloads
/// alongside the offline-replayable [`Receipt`] so persistence never re-evaluates rules.
#[derive(Clone, Debug)]
pub struct EvaluatedRun {
    pub receipt: Receipt,
    scanned_judged: ScannedJudged,
    sla_judged: SlaJudged,
}

impl EvaluatedRun {
    /// Evaluates both rules once over `inputs`, reusing the scanned assessment inside SLA when
    /// both rules share the same `scan_window_days` and normalized `in_scope_assets`.
    pub fn new(inputs: Inputs) -> Self {
        let (scanned, sla, scanned_judged, sla_judged) = {
            let indexed = IndexedInputs::new(&inputs);
            let scanned_overrides =
                normalize_asset_overrides(&inputs.parameters.scanned.in_scope_assets);
            let sla_overrides = normalize_asset_overrides(&inputs.parameters.sla.in_scope_assets);
            let (scanned, scanned_summary) = assess_scanned_with(
                &indexed,
                inputs.parameters.scanned.scan_window_days,
                &scanned_overrides,
            );
            let reuse_scanned = inputs.parameters.scanned.scan_window_days
                == inputs.parameters.sla.scan_window_days
                && scanned_overrides == sla_overrides;
            let (sla, sla_judged) = if reuse_scanned {
                assess_sla_from_scanned(&indexed, &scanned, scanned_summary.clone(), sla_overrides)
            } else {
                let (scanned_for_sla, sla_scanned_summary) = assess_scanned_with(
                    &indexed,
                    inputs.parameters.sla.scan_window_days,
                    &sla_overrides,
                );
                assess_sla_from_scanned(
                    &indexed,
                    &scanned_for_sla,
                    sla_scanned_summary,
                    sla_overrides,
                )
            };
            let scanned_judged = ScannedJudged {
                in_scope_assets: scanned_overrides,
                summary: scanned_summary,
            };
            (scanned, sla, scanned_judged, sla_judged)
        };
        let receipt = Receipt {
            scanned_rule_version: SCANNED_RULE_VERSION.to_owned(),
            sla_rule_version: SLA_RULE_VERSION.to_owned(),
            inputs,
            scanned,
            sla,
        };
        Self {
            receipt,
            scanned_judged,
            sla_judged,
        }
    }

    pub(crate) fn into_parts(self) -> (Receipt, serde_json::Value, serde_json::Value) {
        let scanned_judged = serde_json::to_value(self.scanned_judged).unwrap_or_default();
        let sla_judged = serde_json::to_value(self.sla_judged).unwrap_or_default();
        (self.receipt, scanned_judged, sla_judged)
    }
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        EvaluatedRun::new(inputs).receipt
    }

    /// Replays both rules strictly offline from `self.inputs`. Returns `None` if either stored
    /// rule version is unrecognized.
    pub fn replay(&self) -> Option<(Outcome, Outcome)> {
        if self.scanned_rule_version != SCANNED_RULE_VERSION
            || self.sla_rule_version != SLA_RULE_VERSION
        {
            return None;
        }
        let evaluated = EvaluatedRun::new(self.inputs.clone());
        Some((
            evaluated.receipt.scanned.outcome,
            evaluated.receipt.sla.outcome,
        ))
    }

    /// Replays both rules strictly offline from `self.inputs` under `settings` instead of the
    /// parameters captured at collection time.
    pub fn replay_assessments_with_settings(
        &self,
        settings: &RuleSettings,
    ) -> Option<(ScannedAssessment, SlaAssessment)> {
        if self.scanned_rule_version != SCANNED_RULE_VERSION
            || self.sla_rule_version != SLA_RULE_VERSION
        {
            return None;
        }
        let mut replayed_inputs = self.inputs.clone();
        replayed_inputs.parameters = settings.parameters();
        let evaluated = EvaluatedRun::new(replayed_inputs);
        Some((evaluated.receipt.scanned, evaluated.receipt.sla))
    }

    /// Replays both rules under `settings` and returns their `(scanned, sla)` outcomes.
    pub fn replay_with_settings(&self, settings: &RuleSettings) -> Option<(Outcome, Outcome)> {
        let (scanned, sla) = self.replay_assessments_with_settings(settings)?;
        Some((scanned.outcome, sla.outcome))
    }

    /// Combined run-level outcome across both Tenable VM rules.
    pub fn overall_outcome(&self) -> Outcome {
        if self.scanned.outcome == Outcome::Failed || self.sla.outcome == Outcome::Failed {
            Outcome::Failed
        } else if self.scanned.outcome == Outcome::InsufficientEvidence
            || self.sla.outcome == Outcome::InsufficientEvidence
        {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        }
    }
}

fn non_negative_age(observed_at: DateTime<Utc>, earlier: DateTime<Utc>) -> Duration {
    let delta = observed_at.signed_duration_since(earlier);
    if delta < Duration::zero() {
        Duration::zero()
    } else {
        delta
    }
}

fn summarize_scans(inputs: &Inputs) -> ScansSummary {
    let mut summary = ScansSummary {
        configured_scans: u32::try_from(inputs.scans.len()).unwrap_or(u32::MAX),
        ..ScansSummary::default()
    };
    for scan in &inputs.scans {
        if scan.status.as_deref() == Some("completed") {
            summary.completed_scans = summary.completed_scans.saturating_add(1);
        }
        match scan.scan_type.as_deref() {
            Some("agent" | "local" | "internal") => {
                summary.internal_or_agent_scans = summary.internal_or_agent_scans.saturating_add(1);
            }
            Some("remote" | "external" | "webapp" | "public") => {
                summary.external_or_remote_scans =
                    summary.external_or_remote_scans.saturating_add(1);
            }
            _ => {}
        }
        let candidate = [scan.last_modification_date, scan.start_time]
            .into_iter()
            .flatten()
            .max();
        if let Some(ts) = candidate {
            summary.latest_scan_at = Some(summary.latest_scan_at.map_or(ts, |prev| prev.max(ts)));
        }
    }
    summary
}

struct IndexedInputs<'a> {
    inputs: &'a Inputs,
    assets_by_uuid_lower: BTreeMap<String, &'a TenableAsset>,
    dispositions_by_key: BTreeMap<String, VulnerabilityDisposition>,
}

impl<'a> IndexedInputs<'a> {
    fn new(inputs: &'a Inputs) -> Self {
        let assets_by_uuid_lower = inputs
            .assets
            .iter()
            .map(|asset| (asset.id.to_ascii_lowercase(), asset))
            .collect();
        let dispositions_by_key = inputs
            .register_dispositions
            .iter()
            .map(|entry| (entry.external_key.to_lowercase(), entry.disposition))
            .collect();
        Self {
            inputs,
            assets_by_uuid_lower,
            dispositions_by_key,
        }
    }

    fn disposition_for_key(&self, external_key: &str) -> Option<VulnerabilityDisposition> {
        self.dispositions_by_key
            .get(&external_key.to_lowercase())
            .copied()
    }
}

fn asset_matches_override(asset: &TenableAsset, normalized_override: &str) -> bool {
    asset.id.eq_ignore_ascii_case(normalized_override)
        || asset.display_name.eq_ignore_ascii_case(normalized_override)
        || asset
            .identifiers
            .iter()
            .any(|ident| ident.eq_ignore_ascii_case(normalized_override))
}

fn finding_matches_override(finding: &TenableFinding, normalized_override: &str) -> bool {
    finding.asset_uuid.eq_ignore_ascii_case(normalized_override)
        || finding.asset_name.eq_ignore_ascii_case(normalized_override)
        || finding
            .asset_identifiers
            .iter()
            .any(|ident| ident.eq_ignore_ascii_case(normalized_override))
}

#[derive(Default)]
struct AssetFindingCounts {
    open_critical: u32,
    open_high: u32,
    open_medium: u32,
    open_low: u32,
    overdue_critical: u32,
    overdue_high: u32,
    oldest_open_critical_days: Option<u32>,
    oldest_open_high_days: Option<u32>,
    fixed_count: u32,
    latest_closure_at: Option<DateTime<Utc>>,
}

impl AssetFindingCounts {
    fn add_from(&mut self, other: &Self) {
        self.open_critical = self.open_critical.saturating_add(other.open_critical);
        self.open_high = self.open_high.saturating_add(other.open_high);
        self.open_medium = self.open_medium.saturating_add(other.open_medium);
        self.open_low = self.open_low.saturating_add(other.open_low);
        self.overdue_critical = self.overdue_critical.saturating_add(other.overdue_critical);
        self.overdue_high = self.overdue_high.saturating_add(other.overdue_high);
        self.oldest_open_critical_days = [
            self.oldest_open_critical_days,
            other.oldest_open_critical_days,
        ]
        .into_iter()
        .flatten()
        .max();
        self.oldest_open_high_days = [self.oldest_open_high_days, other.oldest_open_high_days]
            .into_iter()
            .flatten()
            .max();
        self.fixed_count = self.fixed_count.saturating_add(other.fixed_count);
        self.latest_closure_at = [self.latest_closure_at, other.latest_closure_at]
            .into_iter()
            .flatten()
            .max();
    }
}

fn finding_counts_by_asset(indexed: &IndexedInputs<'_>) -> BTreeMap<String, AssetFindingCounts> {
    let inputs = indexed.inputs;
    let crit_limit = inputs
        .parameters
        .sla
        .critical_days
        .and_then(|d| Duration::try_days(i64::from(d)));
    let high_limit = inputs
        .parameters
        .sla
        .high_days
        .and_then(|d| Duration::try_days(i64::from(d)));

    let mut counts: BTreeMap<String, AssetFindingCounts> = BTreeMap::new();
    for finding in &inputs.findings {
        let entry = counts
            .entry(finding.asset_uuid.to_ascii_lowercase())
            .or_default();
        if !finding.state.is_open() {
            entry.fixed_count = entry.fixed_count.saturating_add(1);
            if let Some(closed) = finding.last_fixed {
                entry.latest_closure_at = Some(
                    entry
                        .latest_closure_at
                        .map_or(closed, |prev| prev.max(closed)),
                );
            }
            continue;
        }
        let key = finding_external_key(inputs.deployment, finding);
        if indexed.disposition_for_key(&key).is_some() {
            continue;
        }
        match finding.severity {
            TenableSeverity::Critical => {
                entry.open_critical = entry.open_critical.saturating_add(1);
                if let Some(first_found) = finding.first_found {
                    let age = non_negative_age(inputs.observed_at, first_found);
                    let age_days = u32::try_from(age.num_days()).unwrap_or(u32::MAX);
                    entry.oldest_open_critical_days = Some(
                        entry
                            .oldest_open_critical_days
                            .map_or(age_days, |prev| prev.max(age_days)),
                    );
                    if crit_limit.is_some_and(|limit| age > limit) {
                        entry.overdue_critical = entry.overdue_critical.saturating_add(1);
                    }
                }
            }
            TenableSeverity::High => {
                entry.open_high = entry.open_high.saturating_add(1);
                if let Some(first_found) = finding.first_found {
                    let age = non_negative_age(inputs.observed_at, first_found);
                    let age_days = u32::try_from(age.num_days()).unwrap_or(u32::MAX);
                    entry.oldest_open_high_days = Some(
                        entry
                            .oldest_open_high_days
                            .map_or(age_days, |prev| prev.max(age_days)),
                    );
                    if high_limit.is_some_and(|limit| age > limit) {
                        entry.overdue_high = entry.overdue_high.saturating_add(1);
                    }
                }
            }
            TenableSeverity::Medium => {
                entry.open_medium = entry.open_medium.saturating_add(1);
            }
            TenableSeverity::Low => {
                entry.open_low = entry.open_low.saturating_add(1);
            }
        }
    }
    counts
}

fn scanned_coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any = !inputs.assets.is_empty();
    if let Some(error) = inputs.assets_error {
        coverage = coverage.and(observed_any, error.coverage_reason());
    }
    coverage
}

fn sla_coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any = !inputs.assets.is_empty() || !inputs.findings.is_empty();
    for error in inputs.sla_errors() {
        coverage = coverage.and(observed_any, error.coverage_reason());
    }
    coverage
}

pub(crate) fn source_error_reason(error: SourceError, missing_permissions: &[String]) -> String {
    match error {
        SourceError::PermissionDenied if !missing_permissions.is_empty() => format!(
            "Tenable VM denied access (HTTP 403) because the API user lacks required read-only permissions: {}.",
            missing_permissions.join(", ")
        ),
        other => other.to_string(),
    }
}

struct ScopeEntry<'a> {
    id: String,
    name: String,
    matched_assets: Vec<&'a TenableAsset>,
}

fn assess_scanned_with(
    indexed: &IndexedInputs<'_>,
    scan_window_days: Option<u16>,
    normalized_overrides: &[String],
) -> (ScannedAssessment, ScannedJudgedSummary) {
    let inputs = indexed.inputs;
    let mut coverage = scanned_coverage(inputs);
    let counts_by_asset = finding_counts_by_asset(indexed);
    let window_duration = scan_window_days.and_then(|days| Duration::try_days(i64::from(days)));
    let scans_summary = summarize_scans(inputs);

    let (scope_source, entries): (ScopeSource, Vec<ScopeEntry<'_>>) =
        if !normalized_overrides.is_empty() {
            let list = normalized_overrides
                .iter()
                .map(|override_name| {
                    let matched_assets: Vec<&TenableAsset> = inputs
                        .assets
                        .iter()
                        .filter(|asset| asset_matches_override(asset, override_name))
                        .collect();
                    let id = if matched_assets.len() == 1 {
                        matched_assets[0].id.clone()
                    } else {
                        override_name.clone()
                    };
                    let name = if matched_assets.len() == 1 {
                        matched_assets[0].display_name.clone()
                    } else {
                        override_name.clone()
                    };
                    ScopeEntry {
                        id,
                        name,
                        matched_assets,
                    }
                })
                .collect();
            (ScopeSource::Parameter, list)
        } else {
            let mut sorted_assets: Vec<&TenableAsset> = inputs.assets.iter().collect();
            sorted_assets.sort_by(|a, b| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
                    .then_with(|| a.id.cmp(&b.id))
            });
            let list = sorted_assets
                .into_iter()
                .map(|asset| ScopeEntry {
                    id: asset.id.clone(),
                    name: asset.display_name.clone(),
                    matched_assets: vec![asset],
                })
                .collect();
            (ScopeSource::TenableAssets, list)
        };

    let mut assets = Vec::with_capacity(entries.len());
    let mut summary = ScannedJudgedSummary::default();
    let mut recently_scanned: u32 = 0;
    let mut stale_assets: u32 = 0;
    let mut never_scanned: u32 = 0;
    let mut missing_from_scanner: u32 = 0;
    let mut not_decided: u32 = 0;

    for ScopeEntry {
        id: entry_id,
        name: entry_name,
        matched_assets,
    } in entries
    {
        let mut asset_types_set: BTreeSet<String> = BTreeSet::new();
        let mut os_set: BTreeSet<String> = BTreeSet::new();
        let mut sources_set: BTreeSet<String> = BTreeSet::new();
        let mut combined_counts = AssetFindingCounts::default();
        let mut seen_asset_uuids: BTreeSet<String> = BTreeSet::new();
        let mut any_never_scanned = false;
        let mut oldest_scan: Option<DateTime<Utc>> = None;

        for asset in &matched_assets {
            asset_types_set.extend(asset.types.iter().cloned());
            os_set.extend(asset.operating_systems.iter().cloned());
            sources_set.extend(asset.sources.iter().cloned());
            let uuid_lower = asset.id.to_ascii_lowercase();
            if seen_asset_uuids.insert(uuid_lower.clone())
                && let Some(c) = counts_by_asset.get(&uuid_lower)
            {
                combined_counts.add_from(c);
            }
            match asset.last_scan_at {
                None => any_never_scanned = true,
                Some(ts) => {
                    oldest_scan = Some(oldest_scan.map_or(ts, |prev| prev.min(ts)));
                }
            }
        }

        let (reported_last_scan_at, scan_status, reason) = if inputs.assets_error.is_some() {
            summary.undecided = summary.undecided.saturating_add(1);
            not_decided = not_decided.saturating_add(1);
            (
                if any_never_scanned { None } else { oldest_scan },
                AssetScanStatus::NotDecided,
                "Undecided: Tenable VM asset export did not complete cleanly.".to_owned(),
            )
        } else if matched_assets.is_empty() {
            summary.missing_from_scanner = summary.missing_from_scanner.saturating_add(1);
            missing_from_scanner = missing_from_scanner.saturating_add(1);
            (
                None,
                AssetScanStatus::MissingFromScanner,
                "In-scope asset was not found in the Tenable VM asset inventory export.".to_owned(),
            )
        } else if any_never_scanned {
            summary.never_scanned = summary.never_scanned.saturating_add(1);
            never_scanned = never_scanned.saturating_add(1);
            let detail = if matched_assets.len() > 1 {
                format!(
                    "Matched {} Tenable VM asset records and at least one has never been scanned.",
                    matched_assets.len()
                )
            } else {
                "Asset exists in Tenable VM with no scan timestamp (never scanned).".to_owned()
            };
            (None, AssetScanStatus::NeverScanned, detail)
        } else if let Some(oldest) = oldest_scan {
            summary.scanned_with_timestamp = summary.scanned_with_timestamp.saturating_add(1);
            summary.oldest_scan_at = Some(
                summary
                    .oldest_scan_at
                    .map_or(oldest, |prev| prev.min(oldest)),
            );
            match window_duration {
                None => {
                    not_decided = not_decided.saturating_add(1);
                    (
                        Some(oldest),
                        AssetScanStatus::NotDecided,
                        "Undecided: operator parameter scan_window_days is not set.".to_owned(),
                    )
                }
                Some(window) => {
                    let age = non_negative_age(inputs.observed_at, oldest);
                    if age <= window {
                        recently_scanned = recently_scanned.saturating_add(1);
                        (
                            Some(oldest),
                            AssetScanStatus::Recent,
                            format!(
                                "Scanned {} day(s) ago, within the {} day scan freshness window.",
                                age.num_days(),
                                scan_window_days.unwrap_or(0)
                            ),
                        )
                    } else {
                        stale_assets = stale_assets.saturating_add(1);
                        (
                            Some(oldest),
                            AssetScanStatus::Stale,
                            format!(
                                "Last scanned {} day(s) ago, exceeding the {} day scan freshness window.",
                                age.num_days(),
                                scan_window_days.unwrap_or(0)
                            ),
                        )
                    }
                }
            }
        } else {
            summary.undecided = summary.undecided.saturating_add(1);
            not_decided = not_decided.saturating_add(1);
            (
                None,
                AssetScanStatus::NotDecided,
                "Undecided: asset scan timestamp was unavailable.".to_owned(),
            )
        };

        assets.push(AssetStatus {
            id: entry_id,
            name: entry_name,
            asset_types: asset_types_set.into_iter().collect(),
            operating_systems: os_set.into_iter().collect(),
            sources: sources_set.into_iter().collect(),
            last_scan_at: reported_last_scan_at,
            scan_status,
            open_critical: combined_counts.open_critical,
            open_high: combined_counts.open_high,
            open_medium: combined_counts.open_medium,
            open_low: combined_counts.open_low,
            overdue_critical: combined_counts.overdue_critical,
            overdue_high: combined_counts.overdue_high,
            oldest_open_critical_days: combined_counts.oldest_open_critical_days,
            oldest_open_high_days: combined_counts.oldest_open_high_days,
            fixed_count: combined_counts.fixed_count,
            latest_closure_at: combined_counts.latest_closure_at,
            outcome: scan_status.outcome(),
            reason,
        });
    }

    let in_scope_assets = u32::try_from(assets.len()).unwrap_or(u32::MAX);
    summary.in_scope = in_scope_assets;

    let mut missing_parameters = Vec::new();
    let (outcome, reason) = if let Some(error) = inputs.assets_error {
        (
            Outcome::InsufficientEvidence,
            source_error_reason(error, &inputs.missing_permissions),
        )
    } else if never_scanned > 0 || missing_from_scanner > 0 {
        // Proven never-scanned or missing-from-scanner assets ALWAYS fail, even when
        // `scan_window_days` is unset (`Failed` takes precedence over `SettingNotSet`).
        let mut parts = Vec::new();
        if missing_from_scanner > 0 {
            parts.push(format!("{missing_from_scanner} missing from Tenable VM"));
        }
        if never_scanned > 0 {
            parts.push(format!("{never_scanned} never scanned"));
        }
        if stale_assets > 0 {
            parts.push(format!("{stale_assets} past scan freshness window"));
        }
        (
            Outcome::Failed,
            format!(
                "In-scope Tenable VM asset scan coverage failed across {in_scope_assets} asset(s): {}.",
                parts.join(", ")
            ),
        )
    } else if in_scope_assets == 0 {
        (
            Outcome::InsufficientEvidence,
            "Tenable VM asset export returned zero assets in scope, so scan coverage cannot be proven."
                .to_owned(),
        )
    } else if scan_window_days.is_none() {
        missing_parameters.push(SCAN_WINDOW_DAYS.key.to_owned());
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            test_settings::missing_setting_detail(&SCAN_WINDOW_DAYS),
        )
    } else if stale_assets > 0 {
        (
            Outcome::Failed,
            format!(
                "{stale_assets} of {in_scope_assets} in-scope asset(s) were last scanned more than {} day(s) ago.",
                scan_window_days.unwrap_or(0)
            ),
        )
    } else if not_decided > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{not_decided} of {in_scope_assets} in-scope asset(s) could not be decided for scan coverage."
            ),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {recently_scanned} in-scope asset(s) were scanned in Tenable VM within {} day(s).",
                scan_window_days.unwrap_or(0)
            ),
        )
    };

    let assessment = ScannedAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        scope_source,
        in_scope_assets,
        recently_scanned,
        stale_assets,
        never_scanned,
        missing_from_scanner,
        not_decided,
        scans_summary,
        assets,
    };
    (assessment, summary)
}

/// Pure assessment of Rule 1 (`tenable-vm.assets-scanned@1`).
pub fn assess_scanned(inputs: &Inputs) -> ScannedAssessment {
    let indexed = IndexedInputs::new(inputs);
    let overrides = normalize_asset_overrides(&inputs.parameters.scanned.in_scope_assets);
    assess_scanned_with(
        &indexed,
        inputs.parameters.scanned.scan_window_days,
        &overrides,
    )
    .0
}

fn finding_identifier(finding: &TenableFinding) -> String {
    if let Some(first_cve) = finding.cves.first() {
        if finding.cves.len() > 1 {
            format!(
                "Plugin {} ({}, +{} more)",
                finding.plugin_id,
                first_cve,
                finding.cves.len() - 1
            )
        } else {
            format!("Plugin {} ({first_cve})", finding.plugin_id)
        }
    } else {
        format!("Plugin {}", finding.plugin_id)
    }
}

struct SlaSeverityBucket {
    deadline_days: Option<u16>,
    limit: Option<Duration>,
    dated_open: u32,
    overdue: u32,
    oldest_open_at: Option<DateTime<Utc>>,
}

impl SlaSeverityBucket {
    fn new(deadline_days: Option<u16>) -> Self {
        Self {
            deadline_days,
            limit: deadline_days.and_then(|days| Duration::try_days(i64::from(days))),
            dated_open: 0,
            overdue: 0,
            oldest_open_at: None,
        }
    }

    fn record(
        &mut self,
        finding: &TenableFinding,
        external_key: String,
        asset_name: String,
        first_found: DateTime<Utc>,
        observed_at: DateTime<Utc>,
        open_findings: &mut Vec<FindingSummary>,
    ) {
        let age = non_negative_age(observed_at, first_found);
        let age_days = u32::try_from(age.num_days()).unwrap_or(u32::MAX);
        self.dated_open = self.dated_open.saturating_add(1);
        self.oldest_open_at = Some(
            self.oldest_open_at
                .map_or(first_found, |oldest| oldest.min(first_found)),
        );
        let status = match self.limit {
            Some(limit) if age > limit => {
                self.overdue = self.overdue.saturating_add(1);
                FindingStatus::PastDeadline
            }
            Some(_) => FindingStatus::WithinDeadline,
            None => FindingStatus::DeadlineUnset,
        };
        open_findings.push(FindingSummary {
            external_key,
            asset_id: finding.asset_uuid.clone(),
            asset_name,
            identifier: finding_identifier(finding),
            plugin_id: finding.plugin_id,
            cves: finding.cves.clone(),
            title: finding.plugin_name.clone(),
            severity: finding.severity,
            first_found: Some(first_found),
            age_days: Some(age_days),
            deadline_days: self.deadline_days,
            status,
            ignored_upstream: false,
            cvss3_score_tenths: finding.cvss3_score_tenths,
            vpr_score_tenths: finding.vpr_score_tenths,
        });
    }
}

fn assess_sla_from_scanned(
    indexed: &IndexedInputs<'_>,
    scanned_for_sla: &ScannedAssessment,
    scanned_summary: ScannedJudgedSummary,
    sla_overrides: Vec<String>,
) -> (SlaAssessment, SlaJudged) {
    let inputs = indexed.inputs;

    let in_scope_asset_uuids: BTreeSet<String> = if sla_overrides.is_empty() {
        BTreeSet::new()
    } else {
        inputs
            .assets
            .iter()
            .filter(|asset| {
                sla_overrides
                    .iter()
                    .any(|override_name| asset_matches_override(asset, override_name))
            })
            .map(|asset| asset.id.to_ascii_lowercase())
            .collect()
    };

    let mut critical_bucket = SlaSeverityBucket::new(inputs.parameters.sla.critical_days);
    let mut high_bucket = SlaSeverityBucket::new(inputs.parameters.sla.high_days);
    let mut open_critical_total: u32 = 0;
    let mut open_high_total: u32 = 0;
    let mut open_medium: u32 = 0;
    let mut open_low: u32 = 0;
    let mut missing_first_found_count: u32 = 0;
    let mut disposed_count: u32 = 0;
    let mut fixed_count: u32 = 0;
    let mut open_findings: Vec<FindingSummary> = Vec::new();

    for finding in &inputs.findings {
        let uuid_lower = finding.asset_uuid.to_ascii_lowercase();
        let in_scope = if sla_overrides.is_empty() {
            true
        } else {
            in_scope_asset_uuids.contains(&uuid_lower)
                || sla_overrides
                    .iter()
                    .any(|override_name| finding_matches_override(finding, override_name))
        };
        if !in_scope {
            continue;
        }
        if !finding.state.is_open() {
            fixed_count = fixed_count.saturating_add(1);
            continue;
        }

        let asset_name = indexed
            .assets_by_uuid_lower
            .get(&uuid_lower)
            .map(|asset| asset.display_name.clone())
            .unwrap_or_else(|| finding.asset_name.clone());
        let external_key = finding_external_key(inputs.deployment, finding);

        if let Some(disposition) = indexed.disposition_for_key(&external_key) {
            disposed_count = disposed_count.saturating_add(1);
            if matches!(
                finding.severity,
                TenableSeverity::Critical | TenableSeverity::High
            ) {
                let deadline_days = match finding.severity {
                    TenableSeverity::Critical => inputs.parameters.sla.critical_days,
                    TenableSeverity::High => inputs.parameters.sla.high_days,
                    _ => None,
                };
                let age_days = finding.first_found.map(|ts| {
                    u32::try_from(non_negative_age(inputs.observed_at, ts).num_days())
                        .unwrap_or(u32::MAX)
                });
                let status = match disposition {
                    VulnerabilityDisposition::Accepted => FindingStatus::Accepted,
                    VulnerabilityDisposition::FalsePositive => FindingStatus::FalsePositive,
                };
                open_findings.push(FindingSummary {
                    external_key,
                    asset_id: finding.asset_uuid.clone(),
                    asset_name,
                    identifier: finding_identifier(finding),
                    plugin_id: finding.plugin_id,
                    cves: finding.cves.clone(),
                    title: finding.plugin_name.clone(),
                    severity: finding.severity,
                    first_found: finding.first_found,
                    age_days,
                    deadline_days,
                    status,
                    ignored_upstream: false,
                    cvss3_score_tenths: finding.cvss3_score_tenths,
                    vpr_score_tenths: finding.vpr_score_tenths,
                });
            }
            continue;
        }

        match finding.severity {
            TenableSeverity::Critical => {
                open_critical_total = open_critical_total.saturating_add(1);
                if let Some(first_found) = finding.first_found {
                    critical_bucket.record(
                        finding,
                        external_key,
                        asset_name,
                        first_found,
                        inputs.observed_at,
                        &mut open_findings,
                    );
                } else {
                    missing_first_found_count = missing_first_found_count.saturating_add(1);
                    open_findings.push(FindingSummary {
                        external_key,
                        asset_id: finding.asset_uuid.clone(),
                        asset_name,
                        identifier: finding_identifier(finding),
                        plugin_id: finding.plugin_id,
                        cves: finding.cves.clone(),
                        title: finding.plugin_name.clone(),
                        severity: finding.severity,
                        first_found: None,
                        age_days: None,
                        deadline_days: inputs.parameters.sla.critical_days,
                        status: FindingStatus::MissingFirstFound,
                        ignored_upstream: false,
                        cvss3_score_tenths: finding.cvss3_score_tenths,
                        vpr_score_tenths: finding.vpr_score_tenths,
                    });
                }
            }
            TenableSeverity::High => {
                open_high_total = open_high_total.saturating_add(1);
                if let Some(first_found) = finding.first_found {
                    high_bucket.record(
                        finding,
                        external_key,
                        asset_name,
                        first_found,
                        inputs.observed_at,
                        &mut open_findings,
                    );
                } else {
                    missing_first_found_count = missing_first_found_count.saturating_add(1);
                    open_findings.push(FindingSummary {
                        external_key,
                        asset_id: finding.asset_uuid.clone(),
                        asset_name,
                        identifier: finding_identifier(finding),
                        plugin_id: finding.plugin_id,
                        cves: finding.cves.clone(),
                        title: finding.plugin_name.clone(),
                        severity: finding.severity,
                        first_found: None,
                        age_days: None,
                        deadline_days: inputs.parameters.sla.high_days,
                        status: FindingStatus::MissingFirstFound,
                        ignored_upstream: false,
                        cvss3_score_tenths: finding.cvss3_score_tenths,
                        vpr_score_tenths: finding.vpr_score_tenths,
                    });
                }
            }
            TenableSeverity::Medium => {
                open_medium = open_medium.saturating_add(1);
            }
            TenableSeverity::Low => {
                open_low = open_low.saturating_add(1);
            }
        }
    }

    // Deterministic ordering: PastDeadline -> MissingFirstFound -> DeadlineUnset -> WithinDeadline
    // -> Accepted -> FalsePositive, then Critical before High, then oldest first_found, then key.
    open_findings.sort_by(|a, b| {
        a.status
            .cmp(&b.status)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.first_found.cmp(&b.first_found))
            .then_with(|| a.external_key.cmp(&b.external_key))
    });

    let overdue_critical = critical_bucket.overdue;
    let overdue_high = high_bucket.overdue;
    let mut coverage = sla_coverage(inputs);
    let mut missing_parameters = Vec::new();
    let primary_error = inputs.primary_sla_error();

    let (outcome, reason) = if overdue_critical > 0 || overdue_high > 0 {
        // Proven overdue critical/high findings ALWAYS fail, even with partial asset coverage,
        // stale scans, missing timestamps on other findings, or the other severity's deadline unset.
        (
            Outcome::Failed,
            format!(
                "{overdue_critical} critical and {overdue_high} high open Tenable VM finding(s) exceed the operator's remediation deadline."
            ),
        )
    } else if let Some(error) = primary_error {
        (
            Outcome::InsufficientEvidence,
            source_error_reason(error, &inputs.missing_permissions),
        )
    } else if missing_first_found_count > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{missing_first_found_count} open critical or high Tenable VM finding(s) had no first_found timestamp, so remediation age cannot be proven."
            ),
        )
    } else if scanned_for_sla.outcome != Outcome::Passed {
        if scanned_for_sla
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
        {
            missing_parameters.push(SCAN_WINDOW_DAYS.key.to_owned());
            if critical_bucket.dated_open > 0 && inputs.parameters.sla.critical_days.is_none() {
                missing_parameters.push(CRITICAL_DAYS.key.to_owned());
            }
            if high_bucket.dated_open > 0 && inputs.parameters.sla.high_days.is_none() {
                missing_parameters.push(HIGH_DAYS.key.to_owned());
            }
            let observed = coverage.state() != CoverageState::Unknown;
            coverage = coverage.and(observed, CoverageReason::SettingNotSet);
            (
                Outcome::InsufficientEvidence,
                format!(
                    "Required operator setting(s) not set: {}.",
                    missing_parameters.join(", ")
                ),
            )
        } else if scanned_for_sla.never_scanned > 0 || scanned_for_sla.missing_from_scanner > 0 {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "{} of {} in-scope asset(s) are missing from Tenable VM or have never been scanned; clean remediation SLA cannot be proven until every in-scope asset is recently scanned.",
                    scanned_for_sla
                        .never_scanned
                        .saturating_add(scanned_for_sla.missing_from_scanner),
                    scanned_for_sla.in_scope_assets
                ),
            )
        } else if scanned_for_sla.in_scope_assets == 0 {
            (
                Outcome::InsufficientEvidence,
                "No in-scope assets were found to evaluate Tenable VM remediation deadlines."
                    .to_owned(),
            )
        } else {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "At least one in-scope asset has a stale Tenable VM scan, preventing proof of clean remediation SLA ({}).",
                    scanned_for_sla.reason
                ),
            )
        }
    } else if (critical_bucket.dated_open > 0 && inputs.parameters.sla.critical_days.is_none())
        || (high_bucket.dated_open > 0 && inputs.parameters.sla.high_days.is_none())
    {
        if critical_bucket.dated_open > 0 && inputs.parameters.sla.critical_days.is_none() {
            missing_parameters.push(CRITICAL_DAYS.key.to_owned());
        }
        if high_bucket.dated_open > 0 && inputs.parameters.sla.high_days.is_none() {
            missing_parameters.push(HIGH_DAYS.key.to_owned());
        }
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Open critical/high Tenable VM findings exist, but required remediation deadline setting(s) are not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else {
        let disposition_note = if disposed_count > 0 {
            format!(" {disposed_count} finding(s) covered by active Open Compliance dispositions.")
        } else {
            String::new()
        };
        (
            Outcome::Passed,
            format!(
                "All {} in-scope asset(s) have recent Tenable VM scans and zero open critical or high findings without an active Open Compliance disposition exceed the remediation deadline.{disposition_note}",
                scanned_for_sla.in_scope_assets
            ),
        )
    };

    let judged = SlaJudged {
        in_scope_assets: sla_overrides,
        scanned: scanned_summary,
        missing_first_found_count,
        open_critical: critical_bucket.dated_open,
        oldest_open_critical_at: critical_bucket.oldest_open_at,
        open_high: high_bucket.dated_open,
        oldest_open_high_at: high_bucket.oldest_open_at,
    };

    let assessment = SlaAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        scope_source: scanned_for_sla.scope_source,
        in_scope_assets: scanned_for_sla.in_scope_assets,
        recently_scanned_assets: scanned_for_sla.recently_scanned,
        open_critical: open_critical_total,
        open_high: open_high_total,
        open_medium,
        open_low,
        overdue_critical,
        overdue_high,
        missing_first_found_count,
        disposed_count,
        fixed_count,
        open_findings,
    };
    (assessment, judged)
}

fn assess_sla_with_judged(inputs: &Inputs) -> (SlaAssessment, SlaJudged) {
    let indexed = IndexedInputs::new(inputs);
    let sla_overrides = normalize_asset_overrides(&inputs.parameters.sla.in_scope_assets);
    let (scanned_for_sla, scanned_summary) = assess_scanned_with(
        &indexed,
        inputs.parameters.sla.scan_window_days,
        &sla_overrides,
    );
    assess_sla_from_scanned(&indexed, &scanned_for_sla, scanned_summary, sla_overrides)
}

/// Pure assessment of Rule 2 (`tenable-vm.critical-high-within-sla@1`).
pub fn assess_sla(inputs: &Inputs) -> SlaAssessment {
    assess_sla_with_judged(inputs).0
}

/// Permission state for `Basic [16] + Can View on All Assets` inferred from one run's inputs.
pub fn assets_and_vulns_permission_granted(
    inputs: &Inputs,
    failure: Option<Failure>,
) -> Option<bool> {
    if failure.is_some() {
        return None;
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|p| p == PERM_ASSETS_AND_VULNS)
        || inputs.assets_error == Some(SourceError::PermissionDenied)
        || inputs.vulns_error == Some(SourceError::PermissionDenied)
    {
        return Some(false);
    }
    if inputs.exports_complete() || !inputs.assets.is_empty() || !inputs.findings.is_empty() {
        Some(true)
    } else {
        None
    }
}

/// Permission state for `Basic [16] + Can View [16] on Scans` inferred from one run's inputs.
pub fn scans_permission_granted(inputs: &Inputs, failure: Option<Failure>) -> Option<bool> {
    if failure.is_some() {
        return None;
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|p| p == PERM_SCANS_VIEW)
        || inputs.scans_error == Some(SourceError::PermissionDenied)
    {
        return Some(false);
    }
    if inputs.scans_error.is_none() {
        Some(true)
    } else {
        None
    }
}

/// Whether the run achieved full, error-free visibility across both Tenable VM asset and
/// vulnerability exports with non-empty asset inventory, allowing complete-scan vulnerability
/// auto-closure when the workspace policy enables it.
pub fn scan_complete_for_feed(inputs: &Inputs, failure: Option<Failure>) -> bool {
    failure.is_none()
        && inputs.assets_error.is_none()
        && inputs.vulns_error.is_none()
        && !inputs.assets.is_empty()
}

/// Converts every open (`OPEN`/`REOPENED`) Tenable VM finding across the entire deployment export
/// into [`FeedFinding`] items for the IAN-121 vulnerabilities register.
///
/// Explicitly decoupled from `in_scope_assets` so narrowing the test parameter with
/// `close_missing_on_complete_scan` enabled never falsely auto-closes out-of-scope assets' open
/// findings as `fixed`.
pub fn vulnerability_feed_findings(inputs: &Inputs) -> Vec<FeedFinding> {
    let indexed = IndexedInputs::new(inputs);
    let mut findings = Vec::new();
    for finding in &inputs.findings {
        if !finding.state.is_open() {
            continue;
        }
        let asset_label = indexed
            .assets_by_uuid_lower
            .get(&finding.asset_uuid.to_ascii_lowercase())
            .map(|asset| asset.display_name.as_str())
            .unwrap_or(finding.asset_name.as_str());
        let endpoint_context = match (finding.port, finding.protocol.as_deref()) {
            (Some(port), Some(protocol)) if !protocol.is_empty() => {
                format!(" on port {port}/{protocol}")
            }
            (Some(port), _) => format!(" on port {port}"),
            (None, _) => String::new(),
        };
        let vpr_note = finding
            .vpr_score_tenths
            .map(|tenths| format!("; VPR {:.1}", f64::from(tenths) / 10.0))
            .unwrap_or_default();
        let header = format!(
            "Asset: {asset_label} ({}); Tenable Plugin {}{endpoint_context}{vpr_note}.",
            finding.asset_uuid, finding.plugin_id
        );
        let description = match finding.synopsis.as_deref() {
            Some(syn) if !syn.trim().is_empty() => format!("{header}\n{}", syn.trim()),
            _ => header,
        };
        let severity_scale =
            if finding.cvss3_score_tenths.is_some() || finding.cvss3_vector.is_some() {
                Some("cvss_v3")
            } else {
                Some("qualitative")
            };
        let mut references: Vec<String> = finding
            .cves
            .iter()
            .take(MAX_FEED_REFERENCES.saturating_sub(1))
            .cloned()
            .collect();
        references.push(format!("Tenable-Plugin-{}", finding.plugin_id));
        let found_at = finding
            .first_found
            .or(finding.last_found)
            .unwrap_or(inputs.observed_at)
            .date_naive();

        findings.push(FeedFinding {
            external_key: finding_external_key(inputs.deployment, finding),
            title: finding.plugin_name.clone(),
            description,
            severity: finding.severity.to_feed_severity(),
            severity_scale,
            cvss_score_tenths: finding.cvss3_score_tenths,
            cvss_vector: finding.cvss3_vector.clone(),
            found_at,
            references,
            ignored_upstream: false,
            upstream_ignore_id: None,
            last_seen_at: finding.last_found,
        });
    }
    findings
}

// ---- Fixed-Size Compact Judged Inputs & Offline Portable Replay ----

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScannedJudgedSummary {
    in_scope: u32,
    never_scanned: u32,
    missing_from_scanner: u32,
    scanned_with_timestamp: u32,
    oldest_scan_at: Option<DateTime<Utc>>,
    undecided: u32,
}

impl ScannedJudgedSummary {
    fn consistent(&self) -> bool {
        if (self.scanned_with_timestamp > 0) != self.oldest_scan_at.is_some() {
            return false;
        }
        let sum = self
            .never_scanned
            .checked_add(self.missing_from_scanner)
            .and_then(|n| n.checked_add(self.scanned_with_timestamp))
            .and_then(|n| n.checked_add(self.undecided));
        sum == Some(self.in_scope)
    }

    fn outcome(
        &self,
        scan_window_days: Option<u16>,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        if self.never_scanned > 0 || self.missing_from_scanner > 0 {
            return Some(ContractOutcome::Failed);
        }
        if self.in_scope == 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        let Some(days) = scan_window_days else {
            return Some(ContractOutcome::InsufficientEvidence);
        };
        let window = Duration::try_days(i64::from(days))?;
        if self.undecided > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if let Some(oldest_scan) = self.oldest_scan_at
            && non_negative_age(observed_at, oldest_scan) > window
        {
            return Some(ContractOutcome::Failed);
        }
        Some(ContractOutcome::Passed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScannedJudged {
    in_scope_assets: Vec<String>,
    #[serde(flatten)]
    summary: ScannedJudgedSummary,
}

impl ScannedJudged {
    fn consistent(&self, expected_overrides: &[String]) -> bool {
        self.in_scope_assets == expected_overrides
            && self
                .in_scope_assets
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && (self.in_scope_assets.is_empty()
                || usize::try_from(self.summary.in_scope).ok() == Some(self.in_scope_assets.len()))
            && self.summary.consistent()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SlaJudged {
    in_scope_assets: Vec<String>,
    scanned: ScannedJudgedSummary,
    missing_first_found_count: u32,
    open_critical: u32,
    oldest_open_critical_at: Option<DateTime<Utc>>,
    open_high: u32,
    oldest_open_high_at: Option<DateTime<Utc>>,
}

impl SlaJudged {
    fn consistent(&self, expected_overrides: &[String]) -> bool {
        self.in_scope_assets == expected_overrides
            && self
                .in_scope_assets
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && (self.in_scope_assets.is_empty()
                || usize::try_from(self.scanned.in_scope).ok() == Some(self.in_scope_assets.len()))
            && self.scanned.consistent()
            && (self.open_critical > 0) == self.oldest_open_critical_at.is_some()
            && (self.open_high > 0) == self.oldest_open_high_at.is_some()
    }

    fn outcome(
        &self,
        critical_days: Option<u16>,
        high_days: Option<u16>,
        scan_window_days: Option<u16>,
        observed_at: DateTime<Utc>,
    ) -> Option<ContractOutcome> {
        let critical_overdue = match (critical_days, self.oldest_open_critical_at) {
            (Some(days), Some(oldest)) => {
                non_negative_age(observed_at, oldest) > Duration::try_days(i64::from(days))?
            }
            _ => false,
        };
        let high_overdue = match (high_days, self.oldest_open_high_at) {
            (Some(days), Some(oldest)) => {
                non_negative_age(observed_at, oldest) > Duration::try_days(i64::from(days))?
            }
            _ => false,
        };
        if critical_overdue || high_overdue {
            return Some(ContractOutcome::Failed);
        }
        if self.missing_first_found_count > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if self.scanned.outcome(scan_window_days, observed_at)? != ContractOutcome::Passed {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        if (self.open_critical > 0 && critical_days.is_none())
            || (self.open_high > 0 && high_days.is_none())
        {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

fn judge_scanned(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(SCANNED_PARAMETERS.parameters) {
        return None;
    }
    let expected_overrides = normalize_asset_overrides(
        &judged
            .settings
            .names(IN_SCOPE_ASSETS.key)
            .unwrap_or_default(),
    );
    let parsed = serde_json::from_value::<ScannedJudged>(judged.judged.clone())
        .ok()
        .filter(|value| value.consistent(&expected_overrides))?;
    parsed.summary.outcome(
        judged.settings.days(SCAN_WINDOW_DAYS.key),
        judged.finished_at,
    )
}

fn judge_sla(judged: &Judged<'_>) -> Option<ContractOutcome> {
    if !judged.settings.conforms(SLA_PARAMETERS.parameters) {
        return None;
    }
    let expected_overrides = normalize_asset_overrides(
        &judged
            .settings
            .names(IN_SCOPE_ASSETS.key)
            .unwrap_or_default(),
    );
    let parsed = serde_json::from_value::<SlaJudged>(judged.judged.clone())
        .ok()
        .filter(|value| value.consistent(&expected_overrides))?;
    parsed.outcome(
        judged.settings.days(CRITICAL_DAYS.key),
        judged.settings.days(HIGH_DAYS.key),
        judged.settings.days(SCAN_WINDOW_DAYS.key),
        judged.finished_at,
    )
}

// ---- Connector Contract CheckResult Construction ----

fn target_for(inputs: &Inputs) -> Target {
    let deployment = inputs.deployment.as_str();
    Target {
        id: deployment.to_owned(),
        name: format!("Tenable VM ({deployment})"),
    }
}

fn error_observations(
    inputs: &Inputs,
    include_vulns: bool,
    missing_parameters: &[String],
    finished_at: DateTime<Utc>,
) -> Vec<Observation> {
    let mut facts = Vec::new();
    for key in missing_parameters {
        facts.push(Observation {
            key: format!("missing-parameter-{key}"),
            label: "Parameter not set".to_owned(),
            detail: format!(
                "The operator parameter {key} is not set on this test's Settings page, so the check cannot decide."
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        });
    }
    for (idx, permission) in inputs.missing_permissions.iter().enumerate() {
        if include_vulns && permission == PERM_SCANS_VIEW {
            continue;
        }
        facts.push(Observation {
            key: format!("missing-permission-{idx}"),
            label: "Permission not granted".to_owned(),
            detail: format!("Tenable VM denied access (HTTP 403) requiring {permission}."),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.assets_error
        && error != SourceError::PermissionDenied
    {
        facts.push(Observation {
            key: "collection-error-assets".to_owned(),
            label: "Asset export incomplete".to_owned(),
            detail: source_error_reason(error, &inputs.missing_permissions),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Tenable VM server configuration".to_owned()
            } else {
                format!("{SOURCE} (POST /assets/v2/export)")
            },
            observed_at: finished_at,
        });
    }
    if include_vulns
        && let Some(error) = inputs.vulns_error
        && error != SourceError::PermissionDenied
        && error != SourceError::SecretUnreadable
    {
        facts.push(Observation {
            key: "collection-error-vulns".to_owned(),
            label: "Vulnerability export incomplete".to_owned(),
            detail: source_error_reason(error, &inputs.missing_permissions),
            source: format!("{SOURCE} (POST /vulns/export)"),
            observed_at: finished_at,
        });
    }
    if !include_vulns
        && let Some(error) = inputs.scans_error
        && error != SourceError::PermissionDenied
        && error != SourceError::SecretUnreadable
        && error != SourceError::Authentication
    {
        facts.push(Observation {
            key: "collection-note-scans".to_owned(),
            label: "Supplemental scan history unavailable".to_owned(),
            detail: format!(
                "GET /scans returned an error ({}); asset and vulnerability exports are evaluated independently.",
                source_error_reason(error, &inputs.missing_permissions)
            ),
            source: format!("{SOURCE} (GET /scans)"),
            observed_at: finished_at,
        });
    }
    facts
}

fn asset_resource(id: &str) -> Option<FailingResource> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(FailingResource::new(format!("asset/{id}"), id))
}

fn failed_scans(inputs: &Inputs, assessment: &ScannedAssessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.missing_from_scanner != 0
        || assessment.not_decided != 0
    {
        return None;
    }
    // A scope entry can match several records. Name only the ones that missed the window.
    let parameters = &inputs.parameters.scanned;
    let overrides = normalize_asset_overrides(&parameters.in_scope_assets);
    let window = parameters
        .scan_window_days
        .and_then(|days| Duration::try_days(i64::from(days)));
    let mut resources = Vec::new();
    for asset in &inputs.assets {
        if !overrides.is_empty()
            && !(overrides
                .iter()
                .any(|entry| asset_matches_override(asset, entry)))
        {
            continue;
        }
        if let Some(scan) = asset.last_scan_at
            && non_negative_age(inputs.observed_at, scan) <= window?
        {
            continue;
        }
        resources.push(asset_resource(&asset.id)?);
    }
    Some(resources)
}

fn overdue_assets(assessment: &SlaAssessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.recently_scanned_assets != assessment.in_scope_assets
    {
        return None;
    }
    let mut resources = Vec::new();
    for finding in &assessment.open_findings {
        match finding.status {
            FindingStatus::PastDeadline => resources.push(asset_resource(&finding.asset_id)?),
            FindingStatus::MissingFirstFound | FindingStatus::DeadlineUnset => return None,
            FindingStatus::WithinDeadline
            | FindingStatus::Accepted
            | FindingStatus::FalsePositive => {}
        }
    }
    Some(resources)
}

/// Builds the connector-contract [`CheckResult`] for `tenable-vm.assets-scanned@1` using a
/// pre-evaluated compact judged payload so `store::write_run` never re-runs rule evaluation.
pub(crate) fn scanned_result_with_judged(
    workspace: &str,
    inputs: &Inputs,
    assessment: &ScannedAssessment,
    judged: &serde_json::Value,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;

    let mut base_facts = vec![Observation {
        key: "assets-summary".to_owned(),
        label: "In-scope assets".to_owned(),
        detail: format!(
            "{} of {} in-scope asset(s) scanned within window; {} stale, {} never scanned, {} missing from scanner, {} undecided. Configured scans: {} ({} completed). {}",
            assessment.recently_scanned,
            assessment.in_scope_assets,
            assessment.stale_assets,
            assessment.never_scanned,
            assessment.missing_from_scanner,
            assessment.not_decided,
            assessment.scans_summary.configured_scans,
            assessment.scans_summary.completed_scans,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    base_facts.extend(error_observations(
        inputs,
        false,
        &assessment.missing_parameters,
        finished_at,
    ));

    let blocking_settings: Vec<&str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        assessment
            .missing_parameters
            .iter()
            .map(String::as_str)
            .collect()
    } else {
        Vec::new()
    };

    let mut ordered: Vec<&AssetStatus> = assessment.assets.iter().collect();
    ordered.sort_by_key(|asset| match asset.scan_status {
        AssetScanStatus::MissingFromScanner => 0u8,
        AssetScanStatus::NeverScanned => 1u8,
        AssetScanStatus::Stale => 2u8,
        AssetScanStatus::NotDecided => 3u8,
        AssetScanStatus::Recent => 4u8,
    });

    let target = target_for(inputs);
    let keeping = |kept: usize| {
        let mut observations = base_facts.clone();
        for (idx, asset) in ordered[..kept].iter().enumerate() {
            let scan_text = format_when(asset.last_scan_at, "never");
            let closure_text = format_when(asset.latest_closure_at, "none");
            observations.push(Observation {
                key: format!("asset-{idx}"),
                label: format!("Asset {}", asset.name),
                detail: format!(
                    "Last scan: {scan_text}; open findings: {} critical ({} overdue), {} high ({} overdue), {} medium, {} low; fixed: {} (latest closure: {closure_text}). {}",
                    asset.open_critical,
                    asset.overdue_critical,
                    asset.open_high,
                    asset.overdue_high,
                    asset.open_medium,
                    asset.open_low,
                    asset.fixed_count,
                    asset.reason,
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        if kept < ordered.len() {
            observations.push(Observation {
                key: "assets-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more in-scope asset(s) are counted above and stored in the full run receipt.",
                    ordered.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: SCANNED_RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec!["scans".to_owned(), "assets".to_owned()],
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
                "Tenable VM asset scan coverage across {} in-scope asset(s) ({}).",
                assessment.in_scope_assets,
                inputs.deployment.as_str()
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let result = portable::fit_check(workspace, ordered.len(), keeping);
    portable::without_unfit_resources(
        workspace,
        result.with_failing_resources(failed_scans(inputs, assessment)),
    )
}

/// Builds the connector-contract [`CheckResult`] for `tenable-vm.assets-scanned@1`, trimming
/// per-asset observations by binary search so portable exports always fit within 64 KiB.
pub fn scanned_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &ScannedAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let indexed = IndexedInputs::new(inputs);
    let overrides = normalize_asset_overrides(&inputs.parameters.scanned.in_scope_assets);
    let (_, summary) = assess_scanned_with(
        &indexed,
        inputs.parameters.scanned.scan_window_days,
        &overrides,
    );
    let judged = serde_json::to_value(ScannedJudged {
        in_scope_assets: overrides,
        summary,
    })
    .unwrap_or_default();
    scanned_result_with_judged(workspace, inputs, assessment, &judged, settings, started_at)
}

/// Builds the connector-contract [`CheckResult`] for `tenable-vm.critical-high-within-sla@1` using
/// a pre-evaluated compact judged payload.
pub(crate) fn sla_result_with_judged(
    workspace: &str,
    inputs: &Inputs,
    assessment: &SlaAssessment,
    judged: &serde_json::Value,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let finished_at = inputs.observed_at;

    let mut base_facts = vec![Observation {
        key: "findings-summary".to_owned(),
        label: "Open Tenable VM findings in scope".to_owned(),
        detail: format!(
            "Open findings (excluding Open Compliance dispositions): {} critical ({} overdue), {} high ({} overdue), {} medium, {} low; {} covered by Open Compliance dispositions; {} fixed. {}",
            assessment.open_critical,
            assessment.overdue_critical,
            assessment.open_high,
            assessment.overdue_high,
            assessment.open_medium,
            assessment.open_low,
            assessment.disposed_count,
            assessment.fixed_count,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
    if assessment.missing_first_found_count > 0 {
        base_facts.push(Observation {
            key: "collection-error-missing-first-found".to_owned(),
            label: "Missing first_found timestamps".to_owned(),
            detail: format!(
                "{} open critical or high Tenable VM finding(s) did not report first_found.",
                assessment.missing_first_found_count
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    base_facts.extend(error_observations(
        inputs,
        true,
        &assessment.missing_parameters,
        finished_at,
    ));

    let blocking_settings: Vec<&str> = if assessment
        .coverage_reasons
        .contains(&CoverageReason::SettingNotSet)
    {
        assessment
            .missing_parameters
            .iter()
            .map(String::as_str)
            .collect()
    } else {
        Vec::new()
    };

    let item_observations: Vec<Observation> = assessment
        .open_findings
        .iter()
        .enumerate()
        .map(|(idx, finding)| {
            let status_note = match (finding.status, finding.deadline_days) {
                (FindingStatus::PastDeadline, Some(days)) => {
                    format!("overdue (>{days} day deadline)")
                }
                (FindingStatus::PastDeadline, None) => "overdue".to_owned(),
                (FindingStatus::WithinDeadline, Some(days)) => {
                    format!("within {days} day deadline")
                }
                (FindingStatus::WithinDeadline, None) => "within deadline".to_owned(),
                (FindingStatus::DeadlineUnset, _) => "deadline not set".to_owned(),
                (FindingStatus::MissingFirstFound, _) => "missing first_found timestamp".to_owned(),
                (FindingStatus::Accepted, _) => {
                    "excluded by Open Compliance accepted disposition".to_owned()
                }
                (FindingStatus::FalsePositive, _) => {
                    "excluded by Open Compliance false_positive disposition".to_owned()
                }
            };
            let age_text = finding
                .age_days
                .map(|d| format!("{d} day(s) old"))
                .unwrap_or_else(|| "age unknown".to_owned());
            Observation {
                key: format!("finding-{idx}"),
                label: format!(
                    "{} finding on {}",
                    finding.severity.as_str().to_ascii_uppercase(),
                    finding.asset_name
                ),
                detail: format!(
                    "{} ({}); first found {} ({age_text}, {status_note}).",
                    finding.title,
                    finding.identifier,
                    format_when(finding.first_found, "unknown"),
                ),
                source: format!("{SOURCE}, plugin {}", finding.plugin_id),
                observed_at: finished_at,
            }
        })
        .collect();

    let target = target_for(inputs);
    let keeping = |kept: usize| {
        let mut observations = base_facts.clone();
        observations.extend(item_observations[..kept].iter().cloned());
        if kept < item_observations.len() {
            observations.push(Observation {
                key: "findings-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more critical or high Tenable VM finding(s) are counted above and stored in the full run receipt.",
                    item_observations.len() - kept
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        CheckResult::new(
            Collection {
                rule: SLA_RULE,
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec!["assets".to_owned(), "vulns".to_owned()],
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
                "Tenable VM critical and high remediation SLA across {} in-scope asset(s) ({}).",
                assessment.in_scope_assets,
                inputs.deployment.as_str()
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let result = portable::fit_check(workspace, item_observations.len(), keeping);
    portable::without_unfit_resources(
        workspace,
        result.with_failing_resources(overdue_assets(assessment)),
    )
}

/// Builds the connector-contract [`CheckResult`] for `tenable-vm.critical-high-within-sla@1`,
/// trimming per-finding observations by binary search so portable exports always fit within 64 KiB.
pub fn sla_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &SlaAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let (_, judged_struct) = assess_sla_with_judged(inputs);
    let judged = serde_json::to_value(judged_struct).unwrap_or_default();
    sla_result_with_judged(workspace, inputs, assessment, &judged, settings, started_at)
}
