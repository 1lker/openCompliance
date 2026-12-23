//! Qualys VMDR compliance rules as pure functions of what one run observed.
//!
//! Ships two rules:
//! - `qualys-vmdr.hosts-scanned@1`: Every in-scope host is present in Qualys VMDR and was last
//!   scanned within `scan_window_days`.
//! - `qualys-vmdr.critical-high-within-sla@1`: Every in-scope host has a recent Qualys VMDR scan
//!   and no open Confirmed or Potential critical or high finding (unless accepted or marked false
//!   positive in Open Compliance) stays open longer than `critical_days` or `high_days`, with
//!   Qualys `IS_IGNORED` and `IS_DISABLED` flags recorded as informational context only.
//!
//! Every run stores a full [`Receipt`] (holding zero credentials, secret paths, or raw XML) that
//! replays offline via [`Receipt::replay`], and every recorded check embeds fixed-size judged
//! summaries so portable connector-check bundles fit within [`portable::MAX_BYTES`] (64 KiB) and
//! replay offline via [`portable::Bundle::replay_judged`].

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    Failure,
    model::{
        Inputs, PERM_READER_API, QualysDetection, QualysHost, QualysPlatform, QualysSeverity,
        QualysVmdrParameters, SCANNED_PERMISSIONS, SLA_PERMISSIONS, ScannedParameters,
        SlaParameters, SourceError, VulnerabilityDisposition,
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
    limits::TITLE_MAX,
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings,
    },
    vulnerability_feed::FeedFinding,
};

pub(crate) const SOURCE: &str = "Qualys VMDR (VM API v2)";
pub(crate) const COLLECTOR_VERSION: &str = "qualys-vmdr-collector@1";

/// Maximum length of one host entry in `in_scope_hosts`.
const MAX_HOST_ENTRY_LEN: usize = 256;

/// Matches `0156_vulnerabilities.sql`: `CHECK (length(external_key) BETWEEN 1 AND 160)`.
pub const EXTERNAL_KEY_MAX: usize = TITLE_MAX;

pub const SCANNED_RULE_ID: &str = "qualys-vmdr.hosts-scanned";
pub const SCANNED_RULE_VERSION: &str = "qualys-vmdr.hosts-scanned@1";

pub const SLA_RULE_ID: &str = "qualys-vmdr.critical-high-within-sla";
pub const SLA_RULE_VERSION: &str = "qualys-vmdr.critical-high-within-sla@1";

pub const SCANNED_RULE: RuleIdentity = RuleIdentity {
    id: SCANNED_RULE_ID,
    version: SCANNED_RULE_VERSION,
    provider: Provider::QualysVmdr,
    permissions: &SCANNED_PERMISSIONS,
    check_prefix: "qualys-vmdr-scanned",
    record_addressed: true,
    title: "In-scope hosts recently scanned by Qualys VMDR",
    statement: "Every in-scope host is present in Qualys VMDR and was last scanned within the operator's scan freshness window.",
};

pub const SLA_RULE: RuleIdentity = RuleIdentity {
    id: SLA_RULE_ID,
    version: SLA_RULE_VERSION,
    provider: Provider::QualysVmdr,
    permissions: &SLA_PERMISSIONS,
    check_prefix: "qualys-vmdr-sla",
    record_addressed: true,
    title: "Critical and high Qualys VMDR findings fixed within deadline",
    statement: "Every in-scope host has a recent Qualys VMDR scan and no open critical or high Confirmed or Potential finding (unless accepted or marked false positive in Open Compliance) stays open longer than the operator's remediation deadline.",
};

pub const RULES: [RuleIdentity; 2] = [SCANNED_RULE, SLA_RULE];

pub const SCANNED_CATALOG: CatalogRule = CatalogRule {
    rule: SCANNED_RULE,
    resource_scope: "In-scope hosts from operator test settings (`in_scope_hosts`) or all hosts discovered by Qualys VMDR on the configured regional platform.",
    how_to_fix: "Ensure every in-scope host is onboarded into Qualys VMDR (network scan or Qualys Cloud Agent) and completes a vulnerability scan within your scan freshness window. When evidence is insufficient, confirm the account uses the Qualys Reader role with API access enabled (never Auditor), set Scan freshness window on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: SCANNED_RULE_VERSION,
        checks: "Checks that every in-scope host is known to Qualys VMDR and has a vulnerability scan timestamp within scan_window_days. Reads host inventory (GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic) and merges the latest UTC scan timestamp from host VM detections (GET /api/2.0/fo/asset/host/vm/detection/).",
        passes_when: "The host inventory listing completed with zero errors, at least one host is in scope, and every in-scope host (across all matching records when named in in_scope_hosts) has a scan timestamp within scan_window_days.",
        fails_when: "A complete host listing proves any in-scope host is missing from Qualys VMDR, has never been scanned, or has a last scan timestamp older than scan_window_days.",
        insufficient_when: "Credential files are unreadable, Qualys refused credentials (HTTP 401), the account lacks Reader API access (HTTP 403 or XML code 1901, including Auditor accounts), requests were rate-limited (HTTP 409 with X-RateLimit-ToWait-Sec / XML 1960 or 1965, or HTTP 429), XML was malformed or contained a forbidden internal DTD subset or ENTITY declaration, pagination stopped early, zero hosts are in scope, or scan_window_days is unset with no host already proven missing or never scanned.",
        ..RuleVersion::BASE
    }],
};

pub const SLA_CATALOG: CatalogRule = CatalogRule {
    rule: SLA_RULE,
    resource_scope: "Open Confirmed and Potential Qualys VMDR findings (excluding Info, Information Gathered, and Practice) across every in-scope host, with Qualys IS_IGNORED and IS_DISABLED recorded for context and only Open Compliance dispositions (accepted or false positive) excluding findings from SLA.",
    how_to_fix: "Remediate every overdue critical or high Qualys VMDR finding (or record an approved risk acceptance or false-positive disposition in Open Compliance's vulnerabilities register — Qualys IS_IGNORED and IS_DISABLED do not bypass SLA), and ensure every in-scope host has a recent scan. When evidence is insufficient, confirm the account uses the Qualys Reader role with API access enabled (never Auditor), set Scan freshness window and critical/high remediation deadlines on this test's Settings page, and run the check again.",
    versions: &[RuleVersion {
        version: SLA_RULE_VERSION,
        checks: "Checks that every in-scope host has a recent Qualys VMDR scan and no open Confirmed or Potential critical or high finding (severity mapped from QDS 90-100 / 70-89 with fallback to SEVERITY 5 / 4) without an active Open Compliance disposition stays open longer than critical_days or high_days.",
        passes_when: "Both host inventory and VM detection listings completed with zero errors, every in-scope host was scanned within scan_window_days, and zero open critical or high findings without an active Open Compliance disposition exceed critical_days or high_days.",
        fails_when: "At least one open critical or high Confirmed/Potential finding without an active Open Compliance disposition (including findings marked IS_IGNORED=1 or IS_DISABLED=1 in Qualys) has been open longer than critical_days or high_days, even when another endpoint has partial coverage or a host scan is stale.",
        insufficient_when: "Credential files are unreadable, Qualys refused credentials (HTTP 401), the account lacks Reader API access (HTTP 403 / XML 1901), requests were rate-limited (HTTP 409 with X-RateLimit-ToWait-Sec / XML 1960 or 1965, or HTTP 429), pagination stopped early or XML was malformed, an open critical/high finding lacks FIRST_FOUND_DATETIME, any in-scope host is missing/never scanned/stale, zero hosts are in scope, scan_window_days is unset, or an open critical or high finding without an Open Compliance disposition exists while its deadline parameter is unset.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG: [CatalogRule; 2] = [SCANNED_CATALOG, SLA_CATALOG];

/// Validates one entry of `in_scope_hosts`: trimmed non-empty, at most 256 chars, no control chars.
pub(crate) fn valid_in_scope_host(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= MAX_HOST_ENTRY_LEN
        && !trimmed.chars().any(char::is_control)
}

pub const SCAN_WINDOW_DAYS: Parameter = Parameter {
    key: "scan_window_days",
    label: "Scan freshness window",
    description: "The most whole days since an in-scope host was last scanned by Qualys VMDR before scan coverage fails as stale.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const CRITICAL_DAYS: Parameter = Parameter {
    key: "critical_days",
    label: "Days to fix a critical finding",
    description: "How many whole days an open critical Qualys VMDR finding (unless accepted or marked false positive in Open Compliance) may stay open from first_found to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const HIGH_DAYS: Parameter = Parameter {
    key: "high_days",
    label: "Days to fix a high finding",
    description: "How many whole days an open high Qualys VMDR finding (unless accepted or marked false positive in Open Compliance) may stay open from first_found to the end of the run.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const IN_SCOPE_HOSTS: Parameter = Parameter {
    key: "in_scope_hosts",
    label: "In-scope hosts",
    description: "Optional host IDs, IP addresses, DNS/FQDN names, hostnames, or NetBIOS names required to be scanned by Qualys VMDR. When unset or confirmed empty, every discovered Qualys host is in scope.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_in_scope_host,
    name_hint: "host ID, IP address, FQDN, or hostname (for example prod-web-01.corp.example)",
    ignore_case: true,
};

pub const SCANNED_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SCANNED_RULE.id,
    parameters: &[SCAN_WINDOW_DAYS, IN_SCOPE_HOSTS],
};

pub const SLA_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: SLA_RULE.id,
    parameters: &[CRITICAL_DAYS, HIGH_DAYS, SCAN_WINDOW_DAYS, IN_SCOPE_HOSTS],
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

/// Normalizes operator-supplied `in_scope_hosts` entries into deterministic, deduplicated,
/// sorted lowercase identifiers.
pub fn normalize_host_overrides(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|raw| valid_in_scope_host(raw))
        .map(|raw| raw.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Computes a deterministic `<= 160` character external key for a Qualys VMDR detection,
/// preserving the `qualys_vmdr:{platform}:` prefix even when hashed for length capping.
pub fn detection_external_key(platform: QualysPlatform, detection: &QualysDetection) -> String {
    let raw = match detection
        .unique_vuln_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(unique_id) => format!(
            "qualys_vmdr:{}:{}:{unique_id}",
            platform.as_str(),
            detection.host_id
        ),
        None => match (
            detection.port,
            detection
                .protocol
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty()),
        ) {
            (Some(port), Some(protocol)) => format!(
                "qualys_vmdr:{}:{}:qid-{}:{port}/{}",
                platform.as_str(),
                detection.host_id,
                detection.qid,
                protocol.to_ascii_lowercase()
            ),
            (Some(port), None) => format!(
                "qualys_vmdr:{}:{}:qid-{}:{port}",
                platform.as_str(),
                detection.host_id,
                detection.qid
            ),
            (None, Some(protocol)) => format!(
                "qualys_vmdr:{}:{}:qid-{}:{}",
                platform.as_str(),
                detection.host_id,
                detection.qid,
                protocol.to_ascii_lowercase()
            ),
            (None, None) => format!(
                "qualys_vmdr:{}:{}:qid-{}",
                platform.as_str(),
                detection.host_id,
                detection.qid
            ),
        },
    };
    cap_external_key(raw)
}

fn cap_external_key(raw: String) -> String {
    if raw.chars().count() <= EXTERNAL_KEY_MAX {
        return raw;
    }
    let digest = sha256_hex(raw.as_bytes());
    let suffix = format!(":{}", &digest[..16]);
    let keep = EXTERNAL_KEY_MAX.saturating_sub(suffix.len());
    let prefix: String = raw.chars().take(keep).collect();
    format!("{prefix}{suffix}")
}

/// Resolved `test_settings::Settings` for both Qualys VMDR rules in one run.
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

    /// Converts resolved settings into the normalized receipt [`QualysVmdrParameters`].
    pub fn parameters(&self) -> QualysVmdrParameters {
        QualysVmdrParameters {
            scanned: ScannedParameters {
                scan_window_days: self.scanned.days(SCAN_WINDOW_DAYS.key),
                in_scope_hosts: normalize_host_overrides(
                    &self.scanned.names(IN_SCOPE_HOSTS.key).unwrap_or_default(),
                ),
            },
            sla: SlaParameters {
                critical_days: self.sla.days(CRITICAL_DAYS.key),
                high_days: self.sla.days(HIGH_DAYS.key),
                scan_window_days: self.sla.days(SCAN_WINDOW_DAYS.key),
                in_scope_hosts: normalize_host_overrides(
                    &self.sla.names(IN_SCOPE_HOSTS.key).unwrap_or_default(),
                ),
            },
        }
    }
}

/// Check outcome recorded on a Qualys VMDR assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrOutcome)]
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

/// Where a Qualys VMDR rule's in-scope host list came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrScopeSource)]
pub enum ScopeSource {
    Parameter,
    QualysHosts,
}

/// Scan freshness status established for one in-scope host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrHostScanStatus)]
pub enum HostScanStatus {
    Recent,
    Stale,
    NeverScanned,
    MissingFromScanner,
    NotDecided,
}

impl HostScanStatus {
    pub const fn outcome(self) -> Outcome {
        match self {
            Self::Recent => Outcome::Passed,
            Self::Stale | Self::NeverScanned | Self::MissingFromScanner => Outcome::Failed,
            Self::NotDecided => Outcome::InsufficientEvidence,
        }
    }
}

/// Per-host scan coverage and finding summary exposed in the receipt and connection response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = QualysVmdrHostStatus)]
pub struct HostStatus {
    pub id: String,
    pub name: String,
    #[schema(required = true)]
    pub ip: Option<String>,
    #[schema(required = true)]
    pub dns: Option<String>,
    #[schema(required = true)]
    pub netbios: Option<String>,
    #[schema(required = true)]
    pub os: Option<String>,
    #[schema(required = true)]
    pub tracking_method: Option<String>,
    #[schema(required = true)]
    pub last_scan_at: Option<DateTime<Utc>>,
    pub scan_status: HostScanStatus,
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

/// Assessment of Rule 1 (`qualys-vmdr.hosts-scanned@1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = QualysVmdrScannedAssessment)]
pub struct ScannedAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub scope_source: ScopeSource,
    pub in_scope_hosts: u32,
    pub scanned_recent: u32,
    pub stale_scan: u32,
    pub never_scanned: u32,
    pub missing_from_scanner: u32,
    pub not_decided: u32,
    pub hosts: Vec<HostStatus>,
}

/// SLA standing for one open critical or high Qualys VMDR finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = QualysVmdrFindingStatus)]
pub enum FindingSlaStatus {
    PastDeadline,
    MissingFirstFound,
    DeadlineUnset,
    WithinDeadline,
    Accepted,
    FalsePositive,
}

/// One open critical or high Qualys VMDR finding recorded on the assessment and connection view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = QualysVmdrFindingSummary)]
pub struct QualysFindingSummary {
    pub external_key: String,
    pub asset_id: String,
    pub asset_name: String,
    pub identifier: String,
    pub title: String,
    pub severity: QualysSeverity,
    #[schema(required = true)]
    pub first_found: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub age_days: Option<u32>,
    #[schema(required = true)]
    pub deadline_days: Option<u16>,
    pub status: FindingSlaStatus,
    pub ignored_upstream: bool,
    pub disabled_upstream: bool,
}

/// Assessment of Rule 2 (`qualys-vmdr.critical-high-within-sla@1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = QualysVmdrSlaAssessment)]
pub struct SlaAssessment {
    pub outcome: Outcome,
    pub reason: String,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
    pub scope_source: ScopeSource,
    pub in_scope_hosts: u32,
    pub scanned_recent_hosts: u32,
    pub open_critical: u32,
    pub open_high: u32,
    pub open_medium: u32,
    pub open_low: u32,
    pub overdue_critical: u32,
    pub overdue_high: u32,
    pub disposed_count: u32,
    pub ignored_upstream_count: u32,
    pub disabled_upstream_count: u32,
    pub missing_first_found_count: u32,
    pub fixed_count: u32,
    #[schema(required = true)]
    pub latest_closure_at: Option<DateTime<Utc>>,
    pub open_findings: Vec<QualysFindingSummary>,
}

/// Stored receipt of one Qualys VMDR collection run. Holds all observed domain inputs (never
/// credentials, secret file paths, or raw XML) and both rule assessments, and replays offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub scanned_rule_version: String,
    pub sla_rule_version: String,
    pub inputs: Inputs,
    pub scanned: ScannedAssessment,
    pub sla: SlaAssessment,
}

/// One-pass evaluation of both Qualys VMDR compliance rules, retaining the compact fixed-size
/// judged payloads alongside the offline-replayable [`Receipt`].
#[derive(Clone, Debug)]
pub struct EvaluatedRun {
    pub receipt: Receipt,
    scanned_judged: ScannedJudged,
    sla_judged: SlaJudged,
}

impl EvaluatedRun {
    pub fn new(inputs: Inputs) -> Self {
        let (scanned, sla, scanned_judged, sla_judged) = {
            let indexed = IndexedInputs::new(&inputs);
            let scanned_overrides =
                normalize_host_overrides(&inputs.parameters.scanned.in_scope_hosts);
            let sla_overrides = normalize_host_overrides(&inputs.parameters.sla.in_scope_hosts);
            let (scanned, scanned_summary) = assess_scanned_with(
                &indexed,
                inputs.parameters.scanned.scan_window_days,
                &inputs.parameters.scanned.in_scope_hosts,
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
                    &inputs.parameters.sla.in_scope_hosts,
                );
                assess_sla_from_scanned(
                    &indexed,
                    &scanned_for_sla,
                    sla_scanned_summary,
                    sla_overrides,
                )
            };
            let scanned_judged = ScannedJudged {
                in_scope_hosts: scanned_overrides,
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

    pub fn replay_with_settings(&self, settings: &RuleSettings) -> Option<(Outcome, Outcome)> {
        let (scanned, sla) = self.replay_assessments_with_settings(settings)?;
        Some((scanned.outcome, sla.outcome))
    }

    /// Combined run-level outcome across both Qualys VMDR rules.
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

#[derive(Clone)]
struct DeduplicatedOpenDetection {
    external_key: String,
    host_id: String,
    host_ip: Option<String>,
    host_dns: Option<String>,
    qid: String,
    title: Option<String>,
    severity: QualysSeverity,
    first_found: Option<DateTime<Utc>>,
    last_found: Option<DateTime<Utc>>,
    port: Option<u16>,
    protocol: Option<String>,
    is_ignored: bool,
    is_disabled: bool,
}

fn host_fields_match_override(
    host_id: &str,
    host_ip: Option<&str>,
    host_dns: Option<&str>,
    normalized_override: &str,
) -> bool {
    if host_id.trim().eq_ignore_ascii_case(normalized_override) {
        return true;
    }
    if let Some(ip) = host_ip
        && ip.trim().eq_ignore_ascii_case(normalized_override)
    {
        return true;
    }
    if let Some(dns) = host_dns {
        let trimmed = dns.trim();
        if trimmed.eq_ignore_ascii_case(normalized_override) {
            return true;
        }
        if let Some((short, _)) = trimmed.split_once('.')
            && short.trim().eq_ignore_ascii_case(normalized_override)
        {
            return true;
        }
    }
    false
}

impl DeduplicatedOpenDetection {
    fn identifier(&self) -> String {
        format!("QID-{}", self.qid)
    }

    fn display_title(&self) -> String {
        self.title
            .clone()
            .unwrap_or_else(|| format!("Qualys QID-{}", self.qid))
    }

    fn matches_override(&self, normalized_override: &str) -> bool {
        host_fields_match_override(
            &self.host_id,
            self.host_ip.as_deref(),
            self.host_dns.as_deref(),
            normalized_override,
        )
    }
}

/// Deduplicates open detections sharing the same lowercase `external_key`, keeping the earliest
/// `first_found` timestamp (conservative for SLA), the latest `last_found` and highest severity (`Critical > High > Medium > Low`).
fn deduplicate_open_detections(inputs: &Inputs) -> Vec<DeduplicatedOpenDetection> {
    let mut by_key: BTreeMap<String, DeduplicatedOpenDetection> = BTreeMap::new();
    for det in &inputs.detections {
        if !det.status.is_open() {
            continue;
        }
        let external_key = detection_external_key(inputs.platform, det);
        let key_lower = external_key.to_lowercase();
        match by_key.get_mut(&key_lower) {
            Some(existing) => {
                existing.last_found = existing.last_found.max(det.last_found);
                existing.first_found = match (existing.first_found, det.first_found) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                };
                if det.severity.rank() < existing.severity.rank() {
                    existing.severity = det.severity;
                }
                existing.is_ignored |= det.is_ignored;
                existing.is_disabled |= det.is_disabled;
                if existing.title.is_none() {
                    existing.title = det.title.clone();
                }
                if existing.host_ip.is_none() {
                    existing.host_ip = det.host_ip.clone();
                }
                if existing.host_dns.is_none() {
                    existing.host_dns = det.host_dns.clone();
                }
            }
            None => {
                by_key.insert(
                    key_lower,
                    DeduplicatedOpenDetection {
                        external_key,
                        host_id: det.host_id.clone(),
                        host_ip: det.host_ip.clone(),
                        host_dns: det.host_dns.clone(),
                        qid: det.qid.clone(),
                        title: det.title.clone(),
                        severity: det.severity,
                        first_found: det.first_found,
                        last_found: det.last_found,
                        port: det.port,
                        protocol: det.protocol.clone(),
                        is_ignored: det.is_ignored,
                        is_disabled: det.is_disabled,
                    },
                );
            }
        }
    }
    by_key.into_values().collect()
}

#[derive(Default)]
struct HostFindingStats {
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

impl HostFindingStats {
    fn add_from(&mut self, other: &Self) {
        self.open_critical = self.open_critical.saturating_add(other.open_critical);
        self.open_high = self.open_high.saturating_add(other.open_high);
        self.open_medium = self.open_medium.saturating_add(other.open_medium);
        self.open_low = self.open_low.saturating_add(other.open_low);
        self.overdue_critical = self.overdue_critical.saturating_add(other.overdue_critical);
        self.overdue_high = self.overdue_high.saturating_add(other.overdue_high);
        self.oldest_open_critical_days = match (
            self.oldest_open_critical_days,
            other.oldest_open_critical_days,
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        self.oldest_open_high_days = match (self.oldest_open_high_days, other.oldest_open_high_days)
        {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        self.fixed_count = self.fixed_count.saturating_add(other.fixed_count);
        self.latest_closure_at = match (self.latest_closure_at, other.latest_closure_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
    }
}

struct IndexedInputs<'a> {
    inputs: &'a Inputs,
    hosts_by_id: BTreeMap<&'a str, &'a QualysHost>,
    host_identifiers: Vec<(&'a QualysHost, Vec<String>)>,
    open_detections: Vec<DeduplicatedOpenDetection>,
    dispositions_by_key: BTreeMap<String, VulnerabilityDisposition>,
}

impl<'a> IndexedInputs<'a> {
    fn new(inputs: &'a Inputs) -> Self {
        let hosts_by_id = inputs
            .hosts
            .iter()
            .map(|host| (host.id.as_str(), host))
            .collect();
        let host_identifiers = inputs
            .hosts
            .iter()
            .map(|host| (host, host.normalized_identifiers()))
            .collect();
        let open_detections = deduplicate_open_detections(inputs);
        let dispositions_by_key = inputs
            .register_dispositions
            .iter()
            .map(|entry| (entry.external_key.to_lowercase(), entry.disposition))
            .collect();
        Self {
            inputs,
            hosts_by_id,
            host_identifiers,
            open_detections,
            dispositions_by_key,
        }
    }

    fn disposition_for_key(&self, external_key: &str) -> Option<VulnerabilityDisposition> {
        self.dispositions_by_key
            .get(&external_key.to_lowercase())
            .copied()
    }

    fn host_display_name(
        &self,
        host_id: &str,
        fallback_dns: Option<&str>,
        fallback_ip: Option<&str>,
    ) -> String {
        if let Some(host) = self.hosts_by_id.get(host_id) {
            return host.display_name();
        }
        fallback_dns.or(fallback_ip).unwrap_or(host_id).to_owned()
    }
}

fn stats_by_host(indexed: &IndexedInputs<'_>) -> BTreeMap<String, HostFindingStats> {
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

    let mut stats: BTreeMap<String, HostFindingStats> = BTreeMap::new();

    for det in &indexed.open_detections {
        if indexed.disposition_for_key(&det.external_key).is_some() {
            continue;
        }
        let entry = stats.entry(det.host_id.clone()).or_default();
        let age = det
            .first_found
            .map(|ff| non_negative_age(inputs.observed_at, ff));
        let age_days = age.map(|d| u32::try_from(d.num_days()).unwrap_or(u32::MAX));
        match det.severity {
            QualysSeverity::Critical => {
                entry.open_critical = entry.open_critical.saturating_add(1);
                if let Some(days) = age_days {
                    entry.oldest_open_critical_days = Some(
                        entry
                            .oldest_open_critical_days
                            .map_or(days, |prev| prev.max(days)),
                    );
                }
                if let (Some(a), Some(limit)) = (age, crit_limit)
                    && a > limit
                {
                    entry.overdue_critical = entry.overdue_critical.saturating_add(1);
                }
            }
            QualysSeverity::High => {
                entry.open_high = entry.open_high.saturating_add(1);
                if let Some(days) = age_days {
                    entry.oldest_open_high_days = Some(
                        entry
                            .oldest_open_high_days
                            .map_or(days, |prev| prev.max(days)),
                    );
                }
                if let (Some(a), Some(limit)) = (age, high_limit)
                    && a > limit
                {
                    entry.overdue_high = entry.overdue_high.saturating_add(1);
                }
            }
            QualysSeverity::Medium => {
                entry.open_medium = entry.open_medium.saturating_add(1);
            }
            QualysSeverity::Low => {
                entry.open_low = entry.open_low.saturating_add(1);
            }
        }
    }

    for det in &inputs.detections {
        if !det.status.is_open() {
            let entry = stats.entry(det.host_id.clone()).or_default();
            entry.fixed_count = entry.fixed_count.saturating_add(1);
            if let Some(fixed_at) = det.last_fixed {
                entry.latest_closure_at = Some(
                    entry
                        .latest_closure_at
                        .map_or(fixed_at, |prev| prev.max(fixed_at)),
                );
            }
        }
    }

    stats
}

fn scanned_coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any = !inputs.hosts.is_empty();
    for error in inputs.scanned_errors() {
        coverage = coverage.and(observed_any, error.coverage_reason());
    }
    if inputs.hosts_error == Some(SourceError::PermissionDenied) {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    coverage
}

fn sla_coverage(inputs: &Inputs) -> Coverage {
    let mut coverage = Coverage::complete();
    let observed_any = !inputs.hosts.is_empty() || !inputs.detections.is_empty();
    for error in inputs.all_errors() {
        coverage = coverage.and(observed_any, error.coverage_reason());
    }
    if !inputs.missing_permissions.is_empty() {
        coverage = coverage.and(observed_any, CoverageReason::MissingPermission);
    }
    coverage
}

pub(crate) fn source_error_reason(error: SourceError, missing_permissions: &[String]) -> String {
    match error {
        SourceError::PermissionDenied if !missing_permissions.is_empty() => format!(
            "Qualys VMDR denied access (HTTP 403 / XML 1901) because the configured account lacks required read-only permissions: {}.",
            missing_permissions.join(", ")
        ),
        other => other.to_string(),
    }
}

fn assess_scanned_with(
    indexed: &IndexedInputs<'_>,
    scan_window_days: Option<u16>,
    override_hosts: &[String],
) -> (ScannedAssessment, ScannedJudgedSummary) {
    let inputs = indexed.inputs;
    let mut coverage = scanned_coverage(inputs);
    let normalized_overrides = normalize_host_overrides(override_hosts);
    let hosts_complete = inputs.hosts_complete();
    let window_duration = scan_window_days.and_then(|days| Duration::try_days(i64::from(days)));
    let host_stats = stats_by_host(indexed);

    let (scope_source, scope_items): (ScopeSource, Vec<(String, Vec<&QualysHost>)>) =
        if !normalized_overrides.is_empty() {
            let items = normalized_overrides
                .iter()
                .map(|entry| {
                    let matched: Vec<&QualysHost> = indexed
                        .host_identifiers
                        .iter()
                        .filter(|(_, ids)| ids.iter().any(|id| id == entry))
                        .map(|(host, _)| *host)
                        .collect();
                    (entry.clone(), matched)
                })
                .collect();
            (ScopeSource::Parameter, items)
        } else {
            let mut sorted_hosts: Vec<&QualysHost> = inputs.hosts.iter().collect();
            sorted_hosts.sort_by(|a, b| {
                a.display_name()
                    .to_ascii_lowercase()
                    .cmp(&b.display_name().to_ascii_lowercase())
                    .then_with(|| a.id.cmp(&b.id))
            });
            let items = sorted_hosts
                .into_iter()
                .map(|host| (host.display_name(), vec![host]))
                .collect();
            (ScopeSource::QualysHosts, items)
        };

    let mut host_statuses = Vec::with_capacity(scope_items.len());
    let mut summary = ScannedJudgedSummary::default();
    let mut scanned_recent: u32 = 0;
    let mut stale_scan: u32 = 0;
    let mut never_scanned: u32 = 0;
    let mut missing_from_scanner: u32 = 0;
    let mut not_decided: u32 = 0;

    for (scope_label, matched_hosts) in scope_items {
        if matched_hosts.is_empty() {
            let (scan_status, reason) = if hosts_complete {
                summary.missing_from_scanner = summary.missing_from_scanner.saturating_add(1);
                missing_from_scanner = missing_from_scanner.saturating_add(1);
                (
                    HostScanStatus::MissingFromScanner,
                    format!(
                        "In-scope host '{scope_label}' was not found in Qualys VMDR host inventory."
                    ),
                )
            } else {
                summary.undecided = summary.undecided.saturating_add(1);
                not_decided = not_decided.saturating_add(1);
                (
                    HostScanStatus::NotDecided,
                    format!(
                        "Undecided: Qualys VMDR host inventory did not complete, so '{scope_label}' could not be verified."
                    ),
                )
            };
            host_statuses.push(HostStatus {
                id: scope_label.clone(),
                name: scope_label,
                ip: None,
                dns: None,
                netbios: None,
                os: None,
                tracking_method: None,
                last_scan_at: None,
                scan_status,
                open_critical: 0,
                open_high: 0,
                open_medium: 0,
                open_low: 0,
                overdue_critical: 0,
                overdue_high: 0,
                oldest_open_critical_days: None,
                oldest_open_high_days: None,
                fixed_count: 0,
                latest_closure_at: None,
                outcome: scan_status.outcome(),
                reason,
            });
            continue;
        }

        // Worst-case scan evaluation across all matched host records:
        // never_scanned > stale > recent, using the oldest last_scan_at across matched records.
        let any_never_scanned = matched_hosts.iter().any(|h| h.last_scan_at.is_none());
        let oldest_scan = matched_hosts.iter().filter_map(|h| h.last_scan_at).min();
        let reported_last_scan_at = if any_never_scanned { None } else { oldest_scan };

        let (scan_status, reason) = if any_never_scanned {
            if hosts_complete {
                summary.never_scanned = summary.never_scanned.saturating_add(1);
                never_scanned = never_scanned.saturating_add(1);
                let extra = if matched_hosts.len() > 1 {
                    format!(
                        " ({} matching host records evaluated; at least one has never been scanned)",
                        matched_hosts.len()
                    )
                } else {
                    String::new()
                };
                (
                    HostScanStatus::NeverScanned,
                    format!(
                        "Host has no recorded Qualys VMDR vulnerability scan timestamp{extra}."
                    ),
                )
            } else {
                summary.undecided = summary.undecided.saturating_add(1);
                not_decided = not_decided.saturating_add(1);
                (
                    HostScanStatus::NotDecided,
                    "Undecided: host scan timestamp is absent and Qualys VMDR host inventory did not complete."
                        .to_owned(),
                )
            }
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
                        HostScanStatus::NotDecided,
                        "Undecided: operator parameter scan_window_days is not set.".to_owned(),
                    )
                }
                Some(window) => {
                    let age = non_negative_age(inputs.observed_at, oldest);
                    if age <= window {
                        scanned_recent = scanned_recent.saturating_add(1);
                        (
                            HostScanStatus::Recent,
                            format!(
                                "Scanned {} day(s) ago, within the {} day freshness window.",
                                age.num_days(),
                                scan_window_days.unwrap_or(0)
                            ),
                        )
                    } else {
                        stale_scan = stale_scan.saturating_add(1);
                        (
                            HostScanStatus::Stale,
                            format!(
                                "Last Qualys VMDR scan was {} day(s) ago, exceeding the {} day freshness window.",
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
                HostScanStatus::NotDecided,
                "Undecided: host scan timestamp was unavailable.".to_owned(),
            )
        };

        let primary = matched_hosts[0];
        let mut combined_stats = HostFindingStats::default();
        let mut seen_host_ids = BTreeSet::new();
        for host in &matched_hosts {
            if seen_host_ids.insert(host.id.as_str())
                && let Some(st) = host_stats.get(&host.id)
            {
                combined_stats.add_from(st);
            }
        }
        let id = if matched_hosts.len() == 1 {
            primary.id.clone()
        } else {
            matched_hosts
                .iter()
                .map(|h| h.id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };
        let name = if scope_source == ScopeSource::Parameter && matched_hosts.len() > 1 {
            scope_label
        } else {
            primary.display_name()
        };

        host_statuses.push(HostStatus {
            id,
            name,
            ip: primary.ip.clone(),
            dns: primary.dns.clone(),
            netbios: primary.netbios.clone(),
            os: primary.os.clone(),
            tracking_method: primary.tracking_method.clone(),
            last_scan_at: reported_last_scan_at,
            scan_status,
            open_critical: combined_stats.open_critical,
            open_high: combined_stats.open_high,
            open_medium: combined_stats.open_medium,
            open_low: combined_stats.open_low,
            overdue_critical: combined_stats.overdue_critical,
            overdue_high: combined_stats.overdue_high,
            oldest_open_critical_days: combined_stats.oldest_open_critical_days,
            oldest_open_high_days: combined_stats.oldest_open_high_days,
            fixed_count: combined_stats.fixed_count,
            latest_closure_at: combined_stats.latest_closure_at,
            outcome: scan_status.outcome(),
            reason,
        });
    }

    let in_scope_hosts = u32::try_from(host_statuses.len()).unwrap_or(u32::MAX);
    summary.in_scope = in_scope_hosts;

    let primary_error = inputs.primary_scanned_error();
    let mut missing_parameters = Vec::new();
    let (outcome, reason) = if never_scanned > 0 || missing_from_scanner > 0 || stale_scan > 0 {
        (
            Outcome::Failed,
            format!(
                "{} of {in_scope_hosts} in-scope host(s) failed Qualys VMDR scan coverage ({missing_from_scanner} missing from scanner, {never_scanned} never scanned, {stale_scan} stale).",
                missing_from_scanner
                    .saturating_add(never_scanned)
                    .saturating_add(stale_scan),
            ),
        )
    } else if let Some(error) = primary_error {
        (
            Outcome::InsufficientEvidence,
            source_error_reason(error, &inputs.missing_permissions),
        )
    } else if in_scope_hosts == 0 {
        (
            Outcome::InsufficientEvidence,
            "Qualys VMDR returned zero hosts in scope, so host scan coverage cannot be proven."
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
    } else if coverage.state() != CoverageState::Complete || not_decided > 0 {
        (
            Outcome::InsufficientEvidence,
            "Qualys VMDR host inventory coverage is incomplete.".to_owned(),
        )
    } else {
        (
            Outcome::Passed,
            format!(
                "All {scanned_recent} in-scope host(s) were scanned by Qualys VMDR within {} day(s).",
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
        in_scope_hosts,
        scanned_recent,
        stale_scan,
        never_scanned,
        missing_from_scanner,
        not_decided,
        hosts: host_statuses,
    };
    (assessment, summary)
}

/// Pure assessment of Rule 1 (`qualys-vmdr.hosts-scanned@1`).
pub fn assess_scanned(inputs: &Inputs) -> ScannedAssessment {
    let indexed = IndexedInputs::new(inputs);
    assess_scanned_with(
        &indexed,
        inputs.parameters.scanned.scan_window_days,
        &inputs.parameters.scanned.in_scope_hosts,
    )
    .0
}

fn assess_sla_from_scanned(
    indexed: &IndexedInputs<'_>,
    scanned_for_sla: &ScannedAssessment,
    scanned_summary: ScannedJudgedSummary,
    sla_overrides: Vec<String>,
) -> (SlaAssessment, SlaJudged) {
    let inputs = indexed.inputs;
    let critical_days = inputs.parameters.sla.critical_days;
    let high_days = inputs.parameters.sla.high_days;
    let crit_limit = critical_days.and_then(|d| Duration::try_days(i64::from(d)));
    let high_limit = high_days.and_then(|d| Duration::try_days(i64::from(d)));

    let in_scope_host_ids: BTreeSet<&str> = if sla_overrides.is_empty() {
        inputs.hosts.iter().map(|h| h.id.as_str()).collect()
    } else {
        indexed
            .host_identifiers
            .iter()
            .filter(|(_, ids)| {
                sla_overrides
                    .iter()
                    .any(|entry| ids.iter().any(|id| id == entry))
            })
            .map(|(host, _)| host.id.as_str())
            .collect()
    };

    let detection_in_scope = |det: &DeduplicatedOpenDetection| -> bool {
        if sla_overrides.is_empty() {
            // When no explicit host override is configured, every observed detection is in scope
            // (including when asset/host/ failed so proven overdue findings still fail SLA).
            true
        } else {
            in_scope_host_ids.contains(det.host_id.as_str())
                || sla_overrides
                    .iter()
                    .any(|entry| det.matches_override(entry))
        }
    };

    let mut open_critical: u32 = 0;
    let mut open_high: u32 = 0;
    let mut open_medium: u32 = 0;
    let mut open_low: u32 = 0;
    let mut overdue_critical: u32 = 0;
    let mut overdue_high: u32 = 0;
    let mut oldest_open_critical_at: Option<DateTime<Utc>> = None;
    let mut oldest_open_high_at: Option<DateTime<Utc>> = None;
    let mut disposed_count: u32 = 0;
    let mut ignored_upstream_count: u32 = 0;
    let mut disabled_upstream_count: u32 = 0;
    let mut missing_first_found_count: u32 = 0;
    let mut open_findings: Vec<QualysFindingSummary> = Vec::new();

    for det in &indexed.open_detections {
        if !detection_in_scope(det) {
            continue;
        }
        if det.is_ignored {
            ignored_upstream_count = ignored_upstream_count.saturating_add(1);
        }
        if det.is_disabled {
            disabled_upstream_count = disabled_upstream_count.saturating_add(1);
        }

        let asset_name = indexed.host_display_name(
            &det.host_id,
            det.host_dns.as_deref(),
            det.host_ip.as_deref(),
        );
        let age = det
            .first_found
            .map(|ff| non_negative_age(inputs.observed_at, ff));
        let age_days = age.map(|d| u32::try_from(d.num_days()).unwrap_or(u32::MAX));

        if let Some(disposition) = indexed.disposition_for_key(&det.external_key) {
            disposed_count = disposed_count.saturating_add(1);
            if matches!(
                det.severity,
                QualysSeverity::Critical | QualysSeverity::High
            ) {
                let deadline_days = match det.severity {
                    QualysSeverity::Critical => critical_days,
                    QualysSeverity::High => high_days,
                    _ => None,
                };
                let status = match disposition {
                    VulnerabilityDisposition::Accepted => FindingSlaStatus::Accepted,
                    VulnerabilityDisposition::FalsePositive => FindingSlaStatus::FalsePositive,
                };
                open_findings.push(QualysFindingSummary {
                    external_key: det.external_key.clone(),
                    asset_id: det.host_id.clone(),
                    asset_name,
                    identifier: det.identifier(),
                    title: det.display_title(),
                    severity: det.severity,
                    first_found: det.first_found,
                    age_days,
                    deadline_days,
                    status,
                    ignored_upstream: det.is_ignored,
                    disabled_upstream: det.is_disabled,
                });
            }
            continue;
        }

        match det.severity {
            QualysSeverity::Critical => {
                open_critical = open_critical.saturating_add(1);
                let status = match (det.first_found, age, crit_limit) {
                    (None, _, _) => {
                        missing_first_found_count = missing_first_found_count.saturating_add(1);
                        FindingSlaStatus::MissingFirstFound
                    }
                    (Some(ff), Some(a), Some(limit)) => {
                        oldest_open_critical_at =
                            Some(oldest_open_critical_at.map_or(ff, |prev| prev.min(ff)));
                        if a > limit {
                            overdue_critical = overdue_critical.saturating_add(1);
                            FindingSlaStatus::PastDeadline
                        } else {
                            FindingSlaStatus::WithinDeadline
                        }
                    }
                    (Some(ff), Some(_), None) => {
                        oldest_open_critical_at =
                            Some(oldest_open_critical_at.map_or(ff, |prev| prev.min(ff)));
                        FindingSlaStatus::DeadlineUnset
                    }
                    (Some(_), None, _) => {
                        missing_first_found_count = missing_first_found_count.saturating_add(1);
                        FindingSlaStatus::MissingFirstFound
                    }
                };
                open_findings.push(QualysFindingSummary {
                    external_key: det.external_key.clone(),
                    asset_id: det.host_id.clone(),
                    asset_name,
                    identifier: det.identifier(),
                    title: det.display_title(),
                    severity: QualysSeverity::Critical,
                    first_found: det.first_found,
                    age_days,
                    deadline_days: critical_days,
                    status,
                    ignored_upstream: det.is_ignored,
                    disabled_upstream: det.is_disabled,
                });
            }
            QualysSeverity::High => {
                open_high = open_high.saturating_add(1);
                let status = match (det.first_found, age, high_limit) {
                    (None, _, _) => {
                        missing_first_found_count = missing_first_found_count.saturating_add(1);
                        FindingSlaStatus::MissingFirstFound
                    }
                    (Some(ff), Some(a), Some(limit)) => {
                        oldest_open_high_at =
                            Some(oldest_open_high_at.map_or(ff, |prev| prev.min(ff)));
                        if a > limit {
                            overdue_high = overdue_high.saturating_add(1);
                            FindingSlaStatus::PastDeadline
                        } else {
                            FindingSlaStatus::WithinDeadline
                        }
                    }
                    (Some(ff), Some(_), None) => {
                        oldest_open_high_at =
                            Some(oldest_open_high_at.map_or(ff, |prev| prev.min(ff)));
                        FindingSlaStatus::DeadlineUnset
                    }
                    (Some(_), None, _) => {
                        missing_first_found_count = missing_first_found_count.saturating_add(1);
                        FindingSlaStatus::MissingFirstFound
                    }
                };
                open_findings.push(QualysFindingSummary {
                    external_key: det.external_key.clone(),
                    asset_id: det.host_id.clone(),
                    asset_name,
                    identifier: det.identifier(),
                    title: det.display_title(),
                    severity: QualysSeverity::High,
                    first_found: det.first_found,
                    age_days,
                    deadline_days: high_days,
                    status,
                    ignored_upstream: det.is_ignored,
                    disabled_upstream: det.is_disabled,
                });
            }
            QualysSeverity::Medium => {
                open_medium = open_medium.saturating_add(1);
            }
            QualysSeverity::Low => {
                open_low = open_low.saturating_add(1);
            }
        }
    }

    let mut fixed_count: u32 = 0;
    let mut latest_closure_at: Option<DateTime<Utc>> = None;
    for det in &inputs.detections {
        if !det.status.is_open() {
            let in_scope = if sla_overrides.is_empty() {
                true
            } else {
                in_scope_host_ids.contains(det.host_id.as_str())
                    || sla_overrides.iter().any(|entry| {
                        host_fields_match_override(
                            &det.host_id,
                            det.host_ip.as_deref(),
                            det.host_dns.as_deref(),
                            entry,
                        )
                    })
            };
            if in_scope {
                fixed_count = fixed_count.saturating_add(1);
                if let Some(ts) = det.last_fixed {
                    latest_closure_at = Some(latest_closure_at.map_or(ts, |prev| prev.max(ts)));
                }
            }
        }
    }

    // Deterministic ordering: past_deadline first, then missing_first_found, then deadline_unset,
    // then within_deadline, then disposed; within each group critical before high, oldest first,
    // then external_key.
    open_findings.sort_by(|a, b| {
        let status_rank = |status: FindingSlaStatus| match status {
            FindingSlaStatus::PastDeadline => 0u8,
            FindingSlaStatus::MissingFirstFound => 1u8,
            FindingSlaStatus::DeadlineUnset => 2u8,
            FindingSlaStatus::WithinDeadline => 3u8,
            FindingSlaStatus::Accepted => 4u8,
            FindingSlaStatus::FalsePositive => 5u8,
        };
        status_rank(a.status)
            .cmp(&status_rank(b.status))
            .then_with(|| a.severity.rank().cmp(&b.severity.rank()))
            .then_with(|| a.first_found.cmp(&b.first_found))
            .then_with(|| a.external_key.cmp(&b.external_key))
    });

    let mut coverage = sla_coverage(inputs);
    let mut missing_parameters = Vec::new();
    let primary_error = inputs.primary_error();

    // An unread detection counts where its host is in scope, or names a host the inventory lacks.
    let unread_count = inputs
        .unread_detection_hosts
        .iter()
        .filter(|host| {
            sla_overrides.is_empty()
                || in_scope_host_ids.contains(host.as_str())
                || !inputs.hosts.iter().any(|known| &known.id == *host)
        })
        .count();
    let unread_count = u32::try_from(unread_count).unwrap_or(u32::MAX);
    if unread_count > 0 {
        coverage = coverage.and(true, CoverageReason::NotStated);
    }

    let (outcome, reason) = if overdue_critical > 0 || overdue_high > 0 {
        // Proven SLA breaches ALWAYS fail, even when coverage is partial or hosts are stale.
        (
            Outcome::Failed,
            format!(
                "{overdue_critical} critical and {overdue_high} high open Qualys VMDR finding(s) exceed the operator's remediation deadline."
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
                "{missing_first_found_count} open critical or high Qualys VMDR finding(s) lack a FIRST_FOUND_DATETIME timestamp, so remediation age cannot be proven."
            ),
        )
    } else if unread_count > 0 {
        (
            Outcome::InsufficientEvidence,
            format!(
                "{unread_count} open Qualys VMDR detection(s) state a type, status or severity this check does not know."
            ),
        )
    } else if scanned_for_sla.outcome != Outcome::Passed {
        if scanned_for_sla
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
        {
            missing_parameters.push(SCAN_WINDOW_DAYS.key.to_owned());
            if open_critical > 0 && critical_days.is_none() {
                missing_parameters.push(CRITICAL_DAYS.key.to_owned());
            }
            if open_high > 0 && high_days.is_none() {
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
        } else if scanned_for_sla.in_scope_hosts == 0 {
            (
                Outcome::InsufficientEvidence,
                "Qualys VMDR returned zero hosts in scope, so remediation SLA cannot be proven."
                    .to_owned(),
            )
        } else {
            (
                Outcome::InsufficientEvidence,
                format!(
                    "In-scope host scan coverage is not recent ({}); an empty or clean detection list cannot pass until every in-scope host is recently scanned.",
                    scanned_for_sla.reason
                ),
            )
        }
    } else if (open_critical > 0 && critical_days.is_none())
        || (open_high > 0 && high_days.is_none())
    {
        if open_critical > 0 && critical_days.is_none() {
            missing_parameters.push(CRITICAL_DAYS.key.to_owned());
        }
        if open_high > 0 && high_days.is_none() {
            missing_parameters.push(HIGH_DAYS.key.to_owned());
        }
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        (
            Outcome::InsufficientEvidence,
            format!(
                "Open critical/high findings exist, but required remediation deadline setting(s) are not set: {}.",
                missing_parameters.join(", ")
            ),
        )
    } else {
        let context_note = if ignored_upstream_count > 0 || disabled_upstream_count > 0 {
            format!(
                " ({ignored_upstream_count} marked IS_IGNORED and {disabled_upstream_count} marked IS_DISABLED in Qualys recorded for context.)"
            )
        } else {
            String::new()
        };
        (
            Outcome::Passed,
            format!(
                "All {} in-scope host(s) were recently scanned by Qualys VMDR and zero open critical or high findings without an active Open Compliance disposition exceed the remediation deadline.{context_note}",
                scanned_for_sla.in_scope_hosts
            ),
        )
    };

    let judged = SlaJudged {
        in_scope_hosts: sla_overrides,
        scanned: scanned_summary,
        missing_first_found_count,
        open_critical,
        oldest_open_critical_at,
        open_high,
        oldest_open_high_at,
        unread_count,
    };

    let assessment = SlaAssessment {
        outcome,
        reason,
        coverage: coverage.state(),
        coverage_reasons: coverage.reasons().to_vec(),
        missing_parameters,
        scope_source: scanned_for_sla.scope_source,
        in_scope_hosts: scanned_for_sla.in_scope_hosts,
        scanned_recent_hosts: scanned_for_sla.scanned_recent,
        open_critical,
        open_high,
        open_medium,
        open_low,
        overdue_critical,
        overdue_high,
        disposed_count,
        ignored_upstream_count,
        disabled_upstream_count,
        missing_first_found_count,
        fixed_count,
        latest_closure_at,
        open_findings,
    };
    (assessment, judged)
}

fn assess_sla_with_judged(inputs: &Inputs) -> (SlaAssessment, SlaJudged) {
    let indexed = IndexedInputs::new(inputs);
    let sla_overrides = normalize_host_overrides(&inputs.parameters.sla.in_scope_hosts);
    let (scanned_for_sla, scanned_summary) = assess_scanned_with(
        &indexed,
        inputs.parameters.sla.scan_window_days,
        &inputs.parameters.sla.in_scope_hosts,
    );
    assess_sla_from_scanned(&indexed, &scanned_for_sla, scanned_summary, sla_overrides)
}

/// Pure assessment of Rule 2 (`qualys-vmdr.critical-high-within-sla@1`).
pub fn assess_sla(inputs: &Inputs) -> SlaAssessment {
    assess_sla_with_judged(inputs).0
}

/// Permission state for `Reader (API access; never Auditor)` inferred from one run's observed
/// inputs.
pub fn reader_permission_granted(inputs: &Inputs, failure: Option<Failure>) -> Option<bool> {
    if failure.is_some() {
        return None;
    }
    if inputs
        .missing_permissions
        .iter()
        .any(|p| p == PERM_READER_API)
        || inputs.has_error(SourceError::PermissionDenied)
    {
        return Some(false);
    }
    if inputs.all_listings_complete() || !inputs.hosts.is_empty() || !inputs.detections.is_empty() {
        Some(true)
    } else {
        None
    }
}

/// Whether the run achieved full, internally consistent visibility across both Qualys VMDR
/// endpoints (`asset/host/` and `asset/host/vm/detection/`) with at least one observed host,
/// allowing complete-scan vulnerability auto-closure when the workspace policy enables it.
pub fn scan_complete_for_feed(inputs: &Inputs, failure: Option<Failure>) -> bool {
    failure.is_none()
        && inputs.all_listings_complete()
        // An unread detection may be a finding the register holds: closing on it would be wrong.
        && inputs.unread_detection_hosts.is_empty()
        && inputs.missing_permissions.is_empty()
        && !inputs.hosts.is_empty()
}

/// Converts every open Confirmed/Potential Qualys VMDR detection across the entire platform export
/// into [`FeedFinding`] items for the IAN-121 vulnerabilities register.
///
/// Explicitly decoupled from `in_scope_hosts` so narrowing `in_scope_hosts` when
/// `close_missing_on_complete_scan` is enabled never falsely closes out-of-scope hosts' open
/// findings as `fixed`.
pub fn vulnerability_feed_findings(inputs: &Inputs) -> Vec<FeedFinding> {
    let indexed = IndexedInputs::new(inputs);
    let mut findings = Vec::with_capacity(indexed.open_detections.len());

    for det in &indexed.open_detections {
        let host_label = indexed.host_display_name(
            &det.host_id,
            det.host_dns.as_deref(),
            det.host_ip.as_deref(),
        );
        let endpoint_detail = match (det.port, det.protocol.as_deref()) {
            (Some(port), Some(proto)) => format!(" on {port}/{proto}"),
            (Some(port), None) => format!(" on port {port}"),
            (None, Some(proto)) => format!(" ({proto})"),
            (None, None) => String::new(),
        };
        let disabled_note = if det.is_disabled {
            " Marked IS_DISABLED in Qualys (informational only)."
        } else {
            ""
        };
        let description = format!(
            "Host: {host_label} (ID {}){endpoint_detail}; Qualys QID-{} ({}).{disabled_note}",
            det.host_id,
            det.qid,
            det.severity.as_str()
        );
        let found_at = det.first_found.unwrap_or(inputs.observed_at).date_naive();

        findings.push(FeedFinding {
            external_key: det.external_key.clone(),
            title: det.display_title(),
            description,
            severity: det.severity.feed_severity(),
            severity_scale: Some("qualitative"),
            cvss_score_tenths: None,
            cvss_vector: None,
            found_at,
            references: vec![format!("QID-{}", det.qid)],
            ignored_upstream: det.is_ignored,
            upstream_ignore_id: None,
            last_seen_at: det.last_found,
        });
    }
    findings
}

// ---- Compact Fixed-Size Judged Summaries & Offline Portable Replay ----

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
        if let Some(oldest_scan) = self.oldest_scan_at
            && non_negative_age(observed_at, oldest_scan) > window
        {
            return Some(ContractOutcome::Failed);
        }
        if self.undecided > 0 {
            return Some(ContractOutcome::InsufficientEvidence);
        }
        Some(ContractOutcome::Passed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScannedJudged {
    in_scope_hosts: Vec<String>,
    #[serde(flatten)]
    summary: ScannedJudgedSummary,
}

impl ScannedJudged {
    fn consistent(&self, expected_overrides: &[String]) -> bool {
        self.in_scope_hosts == expected_overrides
            && self.in_scope_hosts.windows(2).all(|pair| pair[0] < pair[1])
            && (self.in_scope_hosts.is_empty()
                || usize::try_from(self.summary.in_scope).ok() == Some(self.in_scope_hosts.len()))
            && self.summary.consistent()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SlaJudged {
    in_scope_hosts: Vec<String>,
    scanned: ScannedJudgedSummary,
    missing_first_found_count: u32,
    open_critical: u32,
    oldest_open_critical_at: Option<DateTime<Utc>>,
    open_high: u32,
    oldest_open_high_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "is_zero")]
    unread_count: u32,
}

/// Keeps a record with nothing unread identical to one made before the count existed.
fn is_zero(count: &u32) -> bool {
    *count == 0
}

impl SlaJudged {
    fn consistent(&self, expected_overrides: &[String]) -> bool {
        let critical_ts_ok = if self.missing_first_found_count == 0 {
            (self.open_critical > 0) == self.oldest_open_critical_at.is_some()
        } else {
            (self.oldest_open_critical_at.is_none() || self.open_critical > 0)
                && (self.open_critical <= self.missing_first_found_count
                    || self.oldest_open_critical_at.is_some())
        };
        let high_ts_ok = if self.missing_first_found_count == 0 {
            (self.open_high > 0) == self.oldest_open_high_at.is_some()
        } else {
            (self.oldest_open_high_at.is_none() || self.open_high > 0)
                && (self.open_high <= self.missing_first_found_count
                    || self.oldest_open_high_at.is_some())
        };
        let total_open = self.open_critical.saturating_add(self.open_high);
        self.in_scope_hosts == expected_overrides
            && self.in_scope_hosts.windows(2).all(|pair| pair[0] < pair[1])
            && (self.in_scope_hosts.is_empty()
                || usize::try_from(self.scanned.in_scope).ok() == Some(self.in_scope_hosts.len()))
            && self.scanned.consistent()
            && self.missing_first_found_count <= total_open
            && critical_ts_ok
            && high_ts_ok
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
        if self.missing_first_found_count > 0 || self.unread_count > 0 {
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
    let expected_overrides = normalize_host_overrides(
        &judged
            .settings
            .names(IN_SCOPE_HOSTS.key)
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
    let expected_overrides = normalize_host_overrides(
        &judged
            .settings
            .names(IN_SCOPE_HOSTS.key)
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
    Target {
        id: inputs.platform.as_str().to_owned(),
        name: format!("Qualys VMDR {}", inputs.platform.as_str()),
    }
}

fn error_observations(
    inputs: &Inputs,
    include_detections: bool,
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
    let has_relevant_perm_denial = inputs.hosts_error == Some(SourceError::PermissionDenied)
        || (include_detections && inputs.detections_error == Some(SourceError::PermissionDenied));
    if has_relevant_perm_denial {
        facts.push(Observation {
            key: "missing-permission-0".to_owned(),
            label: "Permission not granted".to_owned(),
            detail: format!(
                "Qualys VMDR denied access (HTTP 403 / XML 1901) requiring {PERM_READER_API}."
            ),
            source: SOURCE.to_owned(),
            observed_at: finished_at,
        });
    }
    if let Some(error) = inputs.hosts_error
        && error != SourceError::PermissionDenied
    {
        facts.push(Observation {
            key: "collection-error-hosts".to_owned(),
            label: "Host inventory incomplete".to_owned(),
            detail: source_error_reason(error, &inputs.missing_permissions),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Qualys VMDR server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /api/2.0/fo/asset/host/)")
            },
            observed_at: finished_at,
        });
    }
    if include_detections
        && let Some(error) = inputs.detections_error
        && error != SourceError::PermissionDenied
    {
        facts.push(Observation {
            key: "collection-error-detections".to_owned(),
            label: "VM detections incomplete".to_owned(),
            detail: source_error_reason(error, &inputs.missing_permissions),
            source: if error == SourceError::SecretUnreadable {
                "Open Compliance Qualys VMDR server configuration".to_owned()
            } else {
                format!("{SOURCE} (GET /api/2.0/fo/asset/host/vm/detection/)")
            },
            observed_at: finished_at,
        });
    }
    facts
}

fn host_resource(id: &str) -> Option<FailingResource> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(FailingResource::new(format!("host/{id}"), id))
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
    let overrides = normalize_host_overrides(&parameters.in_scope_hosts);
    let window = parameters
        .scan_window_days
        .and_then(|days| Duration::try_days(i64::from(days)));
    let mut resources = Vec::new();
    for host in &inputs.hosts {
        if !overrides.is_empty()
            && !host
                .normalized_identifiers()
                .iter()
                .any(|id| overrides.contains(id))
        {
            continue;
        }
        if let Some(scan) = host.last_scan_at
            && non_negative_age(inputs.observed_at, scan) <= window?
        {
            continue;
        }
        resources.push(host_resource(&host.id)?);
    }
    Some(resources)
}

fn overdue_hosts(assessment: &SlaAssessment) -> Option<Vec<FailingResource>> {
    if assessment.outcome != Outcome::Failed
        || assessment.coverage != CoverageState::Complete
        || assessment.scanned_recent_hosts != assessment.in_scope_hosts
    {
        return None;
    }
    let mut resources = Vec::new();
    for finding in &assessment.open_findings {
        match finding.status {
            FindingSlaStatus::PastDeadline => resources.push(host_resource(&finding.asset_id)?),
            FindingSlaStatus::MissingFirstFound | FindingSlaStatus::DeadlineUnset => return None,
            FindingSlaStatus::WithinDeadline
            | FindingSlaStatus::Accepted
            | FindingSlaStatus::FalsePositive => {}
        }
    }
    Some(resources)
}

/// Builds the connector-contract [`CheckResult`] for `qualys-vmdr.hosts-scanned@1` using a
/// pre-evaluated compact judged payload.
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
        key: "hosts-summary".to_owned(),
        label: "In-scope hosts".to_owned(),
        detail: format!(
            "{} of {} in-scope host(s) recently scanned; {} stale, {} never scanned, {} missing from scanner, {} undecided. {}",
            assessment.scanned_recent,
            assessment.in_scope_hosts,
            assessment.stale_scan,
            assessment.never_scanned,
            assessment.missing_from_scanner,
            assessment.not_decided,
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

    let mut ordered: Vec<&HostStatus> = assessment.hosts.iter().collect();
    ordered.sort_by_key(|host| match host.scan_status {
        HostScanStatus::MissingFromScanner => 0u8,
        HostScanStatus::NeverScanned => 1u8,
        HostScanStatus::Stale => 2u8,
        HostScanStatus::NotDecided => 3u8,
        HostScanStatus::Recent => 4u8,
    });

    let target = target_for(inputs);
    let keeping = |kept: usize| {
        let mut observations = base_facts.clone();
        for (idx, host) in ordered[..kept].iter().enumerate() {
            observations.push(Observation {
                key: format!("host-{idx}"),
                label: format!("Host {}", host.name),
                detail: format!(
                    "Last scan: {}; open critical: {}, high: {}, fixed: {}. {}",
                    format_when(host.last_scan_at, "never"),
                    host.open_critical,
                    host.open_high,
                    host.fixed_count,
                    host.reason,
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        if kept < ordered.len() {
            observations.push(Observation {
                key: "hosts-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more in-scope host(s) are counted above and stored in the full run receipt.",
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
                    requested_scope: vec!["asset/host".to_owned()],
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
                "Qualys VMDR host scan coverage across {} in-scope host(s) ({}).",
                assessment.in_scope_hosts,
                inputs.platform.as_str()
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

/// Builds the connector-contract [`CheckResult`] for `qualys-vmdr.hosts-scanned@1`, fitting
/// portable exports within [`portable::MAX_BYTES`] (64 KiB) while prioritizing failing hosts.
pub fn scanned_result(
    workspace: &str,
    inputs: &Inputs,
    assessment: &ScannedAssessment,
    settings: &Settings,
    started_at: DateTime<Utc>,
) -> CheckResult {
    let indexed = IndexedInputs::new(inputs);
    let (_, summary) = assess_scanned_with(
        &indexed,
        inputs.parameters.scanned.scan_window_days,
        &inputs.parameters.scanned.in_scope_hosts,
    );
    let judged = serde_json::to_value(ScannedJudged {
        in_scope_hosts: normalize_host_overrides(&inputs.parameters.scanned.in_scope_hosts),
        summary,
    })
    .unwrap_or_default();
    scanned_result_with_judged(workspace, inputs, assessment, &judged, settings, started_at)
}

/// Builds the connector-contract [`CheckResult`] for `qualys-vmdr.critical-high-within-sla@1`
/// using a pre-evaluated compact judged payload.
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
        label: "Open Qualys VMDR findings in scope".to_owned(),
        detail: format!(
            "Open findings (excluding Open Compliance dispositions): {} critical ({} overdue), {} high ({} overdue), {} medium, {} low; {} fixed; {} IS_IGNORED and {} IS_DISABLED in Qualys. {}",
            assessment.open_critical,
            assessment.overdue_critical,
            assessment.open_high,
            assessment.overdue_high,
            assessment.open_medium,
            assessment.open_low,
            assessment.fixed_count,
            assessment.ignored_upstream_count,
            assessment.disabled_upstream_count,
            assessment.reason,
        ),
        source: SOURCE.to_owned(),
        observed_at: finished_at,
    }];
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

    let mut item_observations = Vec::with_capacity(assessment.open_findings.len());
    for (idx, finding) in assessment.open_findings.iter().enumerate() {
        let status_note = match finding.status {
            FindingSlaStatus::PastDeadline => {
                format!("past {} day deadline", finding.deadline_days.unwrap_or(0))
            }
            FindingSlaStatus::WithinDeadline => {
                format!("within {} day deadline", finding.deadline_days.unwrap_or(0))
            }
            FindingSlaStatus::Accepted => {
                "excluded by active Open Compliance risk acceptance".to_owned()
            }
            FindingSlaStatus::FalsePositive => {
                "excluded by Open Compliance false-positive disposition".to_owned()
            }
            FindingSlaStatus::MissingFirstFound => {
                "missing FIRST_FOUND_DATETIME timestamp".to_owned()
            }
            FindingSlaStatus::DeadlineUnset => "deadline not set".to_owned(),
        };
        let upstream_note = match (finding.ignored_upstream, finding.disabled_upstream) {
            (true, true) => "; IS_IGNORED=1 and IS_DISABLED=1 in Qualys (informational only)",
            (true, false) => "; IS_IGNORED=1 in Qualys (informational only)",
            (false, true) => "; IS_DISABLED=1 in Qualys (informational only)",
            (false, false) => "",
        };
        let age_text = finding
            .age_days
            .map(|d| format!("{d} day(s) old"))
            .unwrap_or_else(|| "age unknown".to_owned());
        item_observations.push(Observation {
            key: format!("finding-{idx}"),
            label: format!(
                "{} {} on {}",
                finding.severity.as_str().to_ascii_uppercase(),
                finding.identifier,
                finding.asset_name
            ),
            detail: format!(
                "{} ({}) on host {}; first found {} ({age_text}, {status_note}){upstream_note}.",
                finding.title,
                finding.identifier,
                finding.asset_name,
                format_when(finding.first_found, "unknown"),
            ),
            source: format!("{SOURCE}, {}", finding.external_key),
            observed_at: finished_at,
        });
    }

    let target = target_for(inputs);
    let keeping = |kept: usize| {
        let mut observations = base_facts.clone();
        observations.extend(item_observations[..kept].iter().cloned());
        if kept < item_observations.len() {
            observations.push(Observation {
                key: "findings-not-listed".to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{} more open Qualys VMDR finding(s) are counted above and stored in the full run receipt.",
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
                    requested_scope: vec![
                        "asset/host".to_owned(),
                        "asset/host/vm/detection".to_owned(),
                    ],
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
                "Qualys VMDR critical and high remediation SLA across {} in-scope host(s) ({}).",
                assessment.in_scope_hosts,
                inputs.platform.as_str()
            ),
        )
        .with_judged(judged.clone())
        .with_settings(settings.clone())
        .with_blocking_settings(blocking_settings.iter().copied())
    };

    let result = portable::fit_check(workspace, item_observations.len(), keeping);
    portable::without_unfit_resources(
        workspace,
        result.with_failing_resources(overdue_hosts(assessment)),
    )
}

/// Builds the connector-contract [`CheckResult`] for `qualys-vmdr.critical-high-within-sla@1`,
/// fitting portable exports within [`portable::MAX_BYTES`] (64 KiB) while prioritizing overdue
/// findings.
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
