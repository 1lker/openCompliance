//! Azure Defender for Cloud security alerts timely triage check (IAN-502, `ISM-1228`).
//!
//! Reads subscription security alerts via
//! `GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.Security/alerts?api-version=2022-01-01`
//! (<https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list>)
//! combined with Defender pricing plans via
//! `GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.Security/pricings?api-version=2024-01-01`
//! (<https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/list>)
//! to verify that at least one paid Defender threat-detection workload plan is on the `Standard`
//! tier and that no alert at or above the workspace's configured minimum severity remains `Active`
//! beyond its severity triage SLA (or `InProgress` beyond the optional investigation SLA) since
//! `timeGeneratedUtc`.
//!
//! Paging follows `nextLink` until absent through `source::list_all` and reuses ARM HTTP 429 /
//! `Retry-After` handling in `source::Arm` (ARM subscription reads: 250-request token bucket,
//! 25 requests/second refill:
//! <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling>).
//!
//! `ISM-1228` states no universal numeric triage SLA, so every threshold parameter defaults to
//! unset (`None`) and evaluates as `InsufficientEvidence` until configured on this test's
//! Settings page.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashSet},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Evaluation, PRICINGS_READ,
    essential_eight::{checked_inc, normalize, parse_rfc3339, to_judged_value},
    properties, rule, version,
};
use crate::{
    azure::collect::Snapshot,
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::CatalogRule,
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings,
    },
};

/// Microsoft Defender for Cloud Alerts REST API version (`Alerts - List`):
/// <https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list>
pub const SECURITY_ALERTS_API: &str = "2022-01-01";

/// Read permission for Microsoft Defender for Cloud security alerts (included in built-in
/// `Reader`).
pub const SECURITY_ALERTS_READ: &str = "Microsoft.Security/alerts/read";

/// Accepted choices for `minimum_severity` (alerts at or above this severity are evaluated).
pub const MINIMUM_SEVERITY_OPTIONS: &[&str] = &["High", "Medium", "Low"];

/// Posture-only CSPM plan name in `Microsoft.Security/pricings`; does not provide runtime
/// workload threat-detection alerts.
const CLOUD_POSTURE_PLAN: &str = "CloudPosture";

pub const RULE: RuleIdentity = rule(
    "azure-defender-alerts-timely-triage",
    "azure-defender-alerts-timely-triage@1",
    &[SECURITY_ALERTS_READ, PRICINGS_READ],
    "Defender security alerts timely triage",
    "Microsoft Defender for Cloud security alerts are triaged within the operator's SLA.",
);

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Microsoft Defender for Cloud security alerts (Microsoft.Security/alerts) and Defender pricing plans (Microsoft.Security/pricings) in each configured Azure subscription.",
    how_to_fix: "Triage and resolve or investigate overdue Microsoft Defender for Cloud security alerts within the workspace's configured SLAs, enable at least one paid Defender threat-detection workload plan (pricingTier Standard) on the subscription, and configure Minimum alert severity (minimum_severity) and triage SLA hours for every in-scope severity (plus optional max_in_progress_hours) on this test's Settings page. When evidence is insufficient due to missing permissions, assign the connector's identity Reader on the subscription with deploy/azure/setup-read-only.sh, then choose Verify connection and Run now.",
    versions: &[version(
        RULE,
        "Checks that active Microsoft Defender for Cloud security alerts are triaged within your SLAs. Reads subscription alerts (Microsoft.Security/alerts, API version 2022-01-01, following nextLink to the last page) and Defender pricing plans (Microsoft.Security/pricings). Confirms at least one non-deprecated paid Defender threat-detection workload plan (excluding posture-only CloudPosture) is on pricingTier Standard, then checks every Active alert at or above Minimum alert severity (minimum_severity) against its configured severity triage SLA in hours (high_triage_sla_hours, medium_triage_sla_hours, low_triage_sla_hours) and every InProgress alert at or above minimum_severity against the optional Maximum InProgress investigation age (max_in_progress_hours) measured from timeGeneratedUtc. Records the settings and judged summary inputs for offline replay.",
        "Minimum alert severity and every required severity triage SLA are set, at least one paid Defender threat-detection workload plan is Standard, alerts and pricings were read completely with zero unclassified or corrupt-timestamp alerts, and zero alerts at or above minimum_severity remain Active beyond their severity SLA (or InProgress beyond max_in_progress_hours when set).",
        "At least one observed Active alert at or above minimum_severity exceeds its configured severity triage SLA from timeGeneratedUtc, or an observed InProgress alert at or above minimum_severity exceeds the configured max_in_progress_hours investigation SLA.",
        "Minimum alert severity or any required in-scope severity triage SLA is unset on this test's Settings page (ISM-1228 sets no universal numeric SLA), zero paid Defender threat-detection workload plans are enabled on the subscription (pricingTier Standard, excluding CloudPosture), any alert has an unrecognized status or severity or a missing, unparseable, or future timeGeneratedUtc, or an ARM listing failed (403 missing permission, 401 expired credential, HTTP 429 beyond retry budget, or truncated nextLink pagination).",
    )],
};

/// Validates one `minimum_severity` choice (`High`, `Medium`, or `Low`, ASCII case-insensitive).
pub fn valid_minimum_severity(value: &str) -> bool {
    let trimmed = value.trim();
    MINIMUM_SEVERITY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

pub const MINIMUM_SEVERITY: Parameter = Parameter {
    key: "minimum_severity",
    label: "Minimum alert severity",
    description: "Lowest Defender for Cloud alert severity evaluated against triage SLAs (High, Medium, or Low; alerts at or above this severity are in scope).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_minimum_severity,
    name_hint: "High, Medium, or Low",
    ignore_case: true,
};

pub const HIGH_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "high_triage_sla_hours",
    label: "High-severity alert triage SLA (hours)",
    description: "Maximum age in whole hours a High-severity alert may remain Active since timeGeneratedUtc before failing the triage SLA.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "Positive whole number of hours (1 or greater)",
    ignore_case: false,
};

pub const MEDIUM_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "medium_triage_sla_hours",
    label: "Medium-severity alert triage SLA (hours)",
    description: "Maximum age in whole hours a Medium-severity alert may remain Active since timeGeneratedUtc before failing the triage SLA (required when Minimum alert severity is Medium or Low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "Positive whole number of hours (1 or greater)",
    ignore_case: false,
};

pub const LOW_TRIAGE_SLA_HOURS: Parameter = Parameter {
    key: "low_triage_sla_hours",
    label: "Low-severity alert triage SLA (hours)",
    description: "Maximum age in whole hours a Low-severity alert may remain Active since timeGeneratedUtc before failing the triage SLA (required when Minimum alert severity is Low).",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "Positive whole number of hours (1 or greater)",
    ignore_case: false,
};

pub const MAX_IN_PROGRESS_HOURS: Parameter = Parameter {
    key: "max_in_progress_hours",
    label: "Maximum InProgress investigation age (hours)",
    description: "Optional maximum age in whole hours an in-scope alert may remain in InProgress status since timeGeneratedUtc before failing the investigation SLA.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_positive_hours,
    name_hint: "Optional positive whole number of hours (1 or greater)",
    ignore_case: false,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        MINIMUM_SEVERITY,
        HIGH_TRIAGE_SLA_HOURS,
        MEDIUM_TRIAGE_SLA_HOURS,
        LOW_TRIAGE_SLA_HOURS,
        MAX_IN_PROGRESS_HOURS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: RULE.id,
        key: MINIMUM_SEVERITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MINIMUM_SEVERITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: HIGH_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MEDIUM_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: LOW_TRIAGE_SLA_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
    RuleParameterInput {
        rule_id: RULE.id,
        key: MAX_IN_PROGRESS_HOURS.key,
        input: ParameterInput {
            control: Control::Hours,
            bounds: Some(Bounds { min: 1, max: None }),
            options: &[],
        },
    },
];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_defender_alerts,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AlertSeverity {
    Informational,
    Low,
    Medium,
    High,
}

impl AlertSeverity {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "informational" => Some(Self::Informational),
            _ => None,
        }
    }

    fn parse_canonical(raw: &str) -> Option<Self> {
        match raw {
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "informational" => Some(Self::Informational),
            _ => None,
        }
    }

    fn parse_threshold(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }

    fn canonical_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Informational => "informational",
        }
    }

    fn display_str(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Informational => "Informational",
        }
    }

    fn includes(self, candidate: Self) -> bool {
        candidate >= self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertStatus {
    Active,
    InProgress,
    Resolved,
    Dismissed,
}

impl AlertStatus {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "inprogress" => Some(Self::InProgress),
            "resolved" => Some(Self::Resolved),
            "dismissed" => Some(Self::Dismissed),
            _ => None,
        }
    }

    fn canonical_open_str(self) -> Option<&'static str> {
        match self {
            Self::Active => Some("active"),
            Self::InProgress => Some("in_progress"),
            Self::Resolved | Self::Dismissed => None,
        }
    }

    fn display_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::InProgress => "InProgress",
            Self::Resolved => "Resolved",
            Self::Dismissed => "Dismissed",
        }
    }
}

fn is_canonical_severity(value: &str) -> bool {
    AlertSeverity::parse_canonical(value).is_some()
}

fn is_canonical_open_status(value: &str) -> bool {
    matches!(value, "active" | "in_progress")
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AlertBucketSummary {
    severity: String,
    status: String,
    count: usize,
    oldest_time_generated_utc: DateTime<Utc>,
    newest_time_generated_utc: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DefenderAlertsInputs {
    pricings_listed: bool,
    alerts_listed: bool,
    has_paid_threat_detection_plan: bool,
    total_alerts: usize,
    closed_alerts: usize,
    unclassified_alerts: usize,
    corrupt_timestamp_alerts: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    open_buckets: Vec<AlertBucketSummary>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum DefenderAlertsJudged {
    Unreadable,
    Evaluated(DefenderAlertsInputs),
}

impl DefenderAlertsInputs {
    fn consistent(&self, finished_at: DateTime<Utc>) -> bool {
        let entries_valid = self.open_buckets.iter().all(|entry| {
            is_canonical_severity(&entry.severity)
                && is_canonical_open_status(&entry.status)
                && entry.count > 0
                && entry.oldest_time_generated_utc <= entry.newest_time_generated_utc
                && (entry.count > 1
                    || entry.oldest_time_generated_utc == entry.newest_time_generated_utc)
                && entry.newest_time_generated_utc <= finished_at
        });
        let strictly_sorted = self.open_buckets.windows(2).all(|pair| {
            (&pair[0].severity, &pair[0].status) < (&pair[1].severity, &pair[1].status)
        });
        if !entries_valid || !strictly_sorted {
            return false;
        }
        let mut sum = Some(0usize);
        sum = sum.and_then(|acc| acc.checked_add(self.closed_alerts));
        sum = sum.and_then(|acc| acc.checked_add(self.unclassified_alerts));
        sum = sum.and_then(|acc| acc.checked_add(self.corrupt_timestamp_alerts));
        for entry in &self.open_buckets {
            sum = sum.and_then(|acc| acc.checked_add(entry.count));
        }
        sum == Some(self.total_alerts)
    }
}

fn parse_minimum_severity(settings: &Settings) -> Option<AlertSeverity> {
    let raw = settings.label(MINIMUM_SEVERITY.key)?;
    AlertSeverity::parse_threshold(&raw)
}

fn age_exceeds_hours(
    generated_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    sla_hours: u32,
) -> bool {
    if generated_at > finished_at {
        return false;
    }
    let Some(limit_secs) = u128::from(sla_hours).checked_mul(3_600) else {
        return false;
    };
    let delta = finished_at.signed_duration_since(generated_at);
    let Ok(secs) = u128::try_from(delta.num_seconds()) else {
        return false;
    };
    let subsec_nanos = u32::try_from(delta.subsec_nanos()).unwrap_or(0);
    secs > limit_secs || (secs == limit_secs && subsec_nanos > 0)
}

fn format_age_hours(generated_at: DateTime<Utc>, as_of: DateTime<Utc>) -> String {
    let delta = as_of.signed_duration_since(generated_at);
    let Ok(secs) = u128::try_from(delta.num_seconds()) else {
        return "0h".to_owned();
    };
    let whole_hours = secs / 3_600;
    let rem_secs = secs % 3_600;
    let tenths = (rem_secs * 10) / 3_600;
    let subsec_nanos = u32::try_from(delta.subsec_nanos()).unwrap_or(0);
    if rem_secs == 0 && subsec_nanos == 0 {
        format!("{whole_hours}h")
    } else if tenths == 0 {
        format!(">{whole_hours}h")
    } else {
        format!("{whole_hours}.{tenths}h")
    }
}

fn defender_alerts_outcome(
    inputs: &DefenderAlertsInputs,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let Some(min_sev) = parse_minimum_severity(settings) else {
        return Outcome::InsufficientEvidence;
    };
    let high_sla = test_settings::parse_hours_setting(settings, HIGH_TRIAGE_SLA_HOURS.key);
    let medium_sla = test_settings::parse_hours_setting(settings, MEDIUM_TRIAGE_SLA_HOURS.key);
    let low_sla = test_settings::parse_hours_setting(settings, LOW_TRIAGE_SLA_HOURS.key);
    let max_in_progress = test_settings::parse_hours_setting(settings, MAX_IN_PROGRESS_HOURS.key);

    let mut missing_required_sla = high_sla.is_none();
    if min_sev.includes(AlertSeverity::Medium) && medium_sla.is_none() {
        missing_required_sla = true;
    }
    if min_sev.includes(AlertSeverity::Low) && low_sla.is_none() {
        missing_required_sla = true;
    }

    // Check observed overdue alerts first so an observed SLA breach always surfaces as Failed,
    // even when a listing stopped early or another severity's SLA is still unset.
    for bucket in &inputs.open_buckets {
        let Some(sev) = AlertSeverity::parse_canonical(&bucket.severity) else {
            return Outcome::InsufficientEvidence;
        };
        if !min_sev.includes(sev) {
            continue;
        }
        let sla_hours = match bucket.status.as_str() {
            "active" => match sev {
                AlertSeverity::High => high_sla,
                AlertSeverity::Medium => medium_sla,
                AlertSeverity::Low => low_sla,
                AlertSeverity::Informational => None,
            },
            "in_progress" => max_in_progress,
            _ => return Outcome::InsufficientEvidence,
        };
        if let Some(hours) = sla_hours
            && age_exceeds_hours(bucket.oldest_time_generated_utc, finished_at, hours)
        {
            return Outcome::Failed;
        }
    }

    if missing_required_sla
        || !inputs.pricings_listed
        || !inputs.alerts_listed
        || !inputs.has_paid_threat_detection_plan
        || inputs.unclassified_alerts > 0
        || inputs.corrupt_timestamp_alerts > 0
    {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_defender_alerts(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let payload = serde_json::from_value::<DefenderAlertsJudged>(judged.judged.clone()).ok()?;
    match payload {
        DefenderAlertsJudged::Unreadable => Some(Outcome::InsufficientEvidence),
        DefenderAlertsJudged::Evaluated(inputs) => inputs
            .consistent(judged.finished_at)
            .then(|| defender_alerts_outcome(&inputs, &judged.settings, judged.finished_at)),
    }
}

pub(super) fn unreadable_replay(settings: &Settings) -> (Settings, Value) {
    (
        settings.clone(),
        to_judged_value(&DefenderAlertsJudged::Unreadable),
    )
}

fn clean_text(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_control() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = ch.is_whitespace();
        }
    }
    let trimmed = out.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn clean_field(value: &Value) -> Option<String> {
    value.as_str().and_then(clean_text)
}

fn format_resource_identifiers(value: &Value) -> String {
    let mut ids = BTreeSet::new();
    for entry in value.as_array().into_iter().flatten() {
        if let Some(azure_id) = clean_field(&entry["azureResourceId"]) {
            ids.insert(azure_id);
        } else if let Some(workspace_id) = clean_field(&entry["workspaceId"]) {
            if let Some(agent_id) = clean_field(&entry["agentId"]) {
                ids.insert(format!("LogAnalytics:{workspace_id}/{agent_id}"));
            } else {
                ids.insert(format!("LogAnalytics:{workspace_id}"));
            }
        } else if let Some(kind) = clean_field(&entry["type"]) {
            ids.insert(kind);
        }
    }
    if ids.is_empty() {
        "none".to_owned()
    } else {
        ids.into_iter().collect::<Vec<_>>().join(", ")
    }
}

fn unique_obs_key(seen: &mut HashSet<String>, base: String) -> String {
    if seen.insert(base.clone()) {
        return base;
    }
    let mut suffix: usize = 2;
    loop {
        let candidate = format!("{base}-{suffix}");
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

struct OverdueAlert {
    base_key: String,
    system_alert_id: String,
    display_name: String,
    alert_type: String,
    severity: AlertSeverity,
    status: AlertStatus,
    compromised_entity: String,
    resource_identifiers: String,
    generated_at: DateTime<Utc>,
    sla_hours: u32,
}

struct UndecidedAlert {
    base_key: String,
    system_alert_id: String,
    display_name: String,
    reason: &'static str,
}

pub(super) fn evaluate(
    snapshot: &Snapshot,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.gap(&snapshot.pricings, "Defender pricing configuration");
    eval.gap(&snapshot.security_alerts, "Defender security alerts");

    // Identify active paid Defender threat-detection workload plans (pricingTier == Standard,
    // non-deprecated, excluding posture-only CloudPosture).
    let mut paid_plans: BTreeMap<String, String> = BTreeMap::new();
    let mut cloud_posture_standard = false;
    for pricing in &snapshot.pricings.items {
        let Some(plan_name) = clean_field(&pricing["name"]) else {
            continue;
        };
        let props = properties(pricing);
        if props["deprecated"] == Value::Bool(true) {
            continue;
        }
        let is_standard = props["pricingTier"]
            .as_str()
            .is_some_and(|tier| tier.trim().eq_ignore_ascii_case("Standard"));
        if !is_standard {
            continue;
        }
        if plan_name.eq_ignore_ascii_case(CLOUD_POSTURE_PLAN) {
            cloud_posture_standard = true;
            continue;
        }
        paid_plans.entry(normalize(&plan_name)).or_insert(plan_name);
    }
    let has_paid_threat_detection_plan = !paid_plans.is_empty();

    let min_severity = parse_minimum_severity(settings);
    let high_sla = test_settings::parse_hours_setting(settings, HIGH_TRIAGE_SLA_HOURS.key);
    let medium_sla = test_settings::parse_hours_setting(settings, MEDIUM_TRIAGE_SLA_HOURS.key);
    let low_sla = test_settings::parse_hours_setting(settings, LOW_TRIAGE_SLA_HOURS.key);
    let max_in_progress = test_settings::parse_hours_setting(settings, MAX_IN_PROGRESS_HOURS.key);

    let mut seen_alerts: HashSet<String> = HashSet::new();
    let mut total_alerts: usize = 0;
    let mut closed_alerts: usize = 0;
    let mut resolved_alerts: usize = 0;
    let mut dismissed_alerts: usize = 0;
    let mut unclassified_alerts: usize = 0;
    let mut corrupt_timestamp_alerts: usize = 0;
    let mut count_overflow = false;
    let mut open_map: BTreeMap<(&'static str, &'static str), AlertBucketSummary> = BTreeMap::new();
    let mut overdue_alerts: Vec<OverdueAlert> = Vec::new();
    let mut undecided_alerts: Vec<UndecidedAlert> = Vec::new();

    for (index, alert) in snapshot.security_alerts.items.iter().enumerate() {
        let props = properties(alert);
        let sys_id = clean_field(&props["systemAlertId"]);
        let arm_id = clean_field(&alert["id"]);
        let name = clean_field(&alert["name"]);

        if let Some(ref id) = sys_id {
            if !seen_alerts.insert(format!("sys:{}", normalize(id))) {
                continue;
            }
        } else if let Some(ref id) = arm_id
            && !seen_alerts.insert(format!("arm:{}", normalize(id)))
        {
            continue;
        }

        if !checked_inc(&mut total_alerts) {
            count_overflow = true;
            break;
        }

        let base_key = sys_id
            .as_deref()
            .or(name.as_deref())
            .or(arm_id.as_deref())
            .map(normalize)
            .unwrap_or_else(|| format!("index-{index}"));
        let display_id = sys_id
            .or(name)
            .or(arm_id)
            .unwrap_or_else(|| format!("alert-{index}"));
        let display_name =
            clean_field(&props["alertDisplayName"]).unwrap_or_else(|| "not reported".to_owned());
        let alert_type =
            clean_field(&props["alertType"]).unwrap_or_else(|| "not reported".to_owned());

        // Microsoft Defender for Cloud 2022-01-01 alerts.json Swagger defaults omitted `status`
        // to "Active" (<https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list>).
        let status = match props.get("status") {
            None | Some(Value::Null) => Some(AlertStatus::Active),
            Some(Value::String(raw)) => AlertStatus::parse(raw),
            Some(_) => None,
        };
        let severity = props["severity"].as_str().and_then(AlertSeverity::parse);
        let raw_ts = &props["timeGeneratedUtc"];

        match status {
            Some(AlertStatus::Resolved | AlertStatus::Dismissed) => {
                if !raw_ts.is_null() && parse_rfc3339(raw_ts).is_none() {
                    if !checked_inc(&mut corrupt_timestamp_alerts) {
                        count_overflow = true;
                        break;
                    }
                    undecided_alerts.push(UndecidedAlert {
                        base_key,
                        system_alert_id: display_id,
                        display_name,
                        reason: "unparseable timeGeneratedUtc",
                    });
                } else {
                    if !checked_inc(&mut closed_alerts) {
                        count_overflow = true;
                        break;
                    }
                    if status == Some(AlertStatus::Resolved) {
                        let _ = checked_inc(&mut resolved_alerts);
                    } else {
                        let _ = checked_inc(&mut dismissed_alerts);
                    }
                }
            }
            Some(open_status @ (AlertStatus::Active | AlertStatus::InProgress)) => {
                let Some(sev) = severity else {
                    if !checked_inc(&mut unclassified_alerts) {
                        count_overflow = true;
                        break;
                    }
                    undecided_alerts.push(UndecidedAlert {
                        base_key,
                        system_alert_id: display_id,
                        display_name,
                        reason: "missing or unrecognized alert severity",
                    });
                    continue;
                };
                let Some(generated_at) = parse_rfc3339(raw_ts) else {
                    if !checked_inc(&mut corrupt_timestamp_alerts) {
                        count_overflow = true;
                        break;
                    }
                    undecided_alerts.push(UndecidedAlert {
                        base_key,
                        system_alert_id: display_id,
                        display_name,
                        reason: "missing or unparseable timeGeneratedUtc",
                    });
                    continue;
                };
                if generated_at > as_of {
                    if !checked_inc(&mut corrupt_timestamp_alerts) {
                        count_overflow = true;
                        break;
                    }
                    undecided_alerts.push(UndecidedAlert {
                        base_key,
                        system_alert_id: display_id,
                        display_name,
                        reason: "timeGeneratedUtc is after read time",
                    });
                    continue;
                }

                let bucket_key = (
                    sev.canonical_str(),
                    open_status.canonical_open_str().unwrap_or("active"),
                );
                let mut bucket_overflow = false;
                open_map
                    .entry(bucket_key)
                    .and_modify(|summary| {
                        if !checked_inc(&mut summary.count) {
                            bucket_overflow = true;
                            return;
                        }
                        if generated_at < summary.oldest_time_generated_utc {
                            summary.oldest_time_generated_utc = generated_at;
                        }
                        if generated_at > summary.newest_time_generated_utc {
                            summary.newest_time_generated_utc = generated_at;
                        }
                    })
                    .or_insert(AlertBucketSummary {
                        severity: bucket_key.0.to_owned(),
                        status: bucket_key.1.to_owned(),
                        count: 1,
                        oldest_time_generated_utc: generated_at,
                        newest_time_generated_utc: generated_at,
                    });
                if bucket_overflow {
                    count_overflow = true;
                    break;
                }

                if let Some(min_sev) = min_severity
                    && min_sev.includes(sev)
                {
                    let sla = match open_status {
                        AlertStatus::Active => match sev {
                            AlertSeverity::High => high_sla,
                            AlertSeverity::Medium => medium_sla,
                            AlertSeverity::Low => low_sla,
                            AlertSeverity::Informational => None,
                        },
                        AlertStatus::InProgress => max_in_progress,
                        AlertStatus::Resolved | AlertStatus::Dismissed => None,
                    };
                    if let Some(sla_hours) = sla
                        && age_exceeds_hours(generated_at, as_of, sla_hours)
                    {
                        overdue_alerts.push(OverdueAlert {
                            base_key,
                            system_alert_id: display_id,
                            display_name,
                            alert_type,
                            severity: sev,
                            status: open_status,
                            compromised_entity: clean_field(&props["compromisedEntity"])
                                .unwrap_or_else(|| "not reported".to_owned()),
                            resource_identifiers: format_resource_identifiers(
                                &props["resourceIdentifiers"],
                            ),
                            generated_at,
                            sla_hours,
                        });
                    }
                }
            }
            None => {
                if !checked_inc(&mut unclassified_alerts) {
                    count_overflow = true;
                    break;
                }
                undecided_alerts.push(UndecidedAlert {
                    base_key,
                    system_alert_id: display_id,
                    display_name,
                    reason: "unrecognized alert status",
                });
            }
        }
    }

    let inputs = DefenderAlertsInputs {
        pricings_listed: snapshot.pricings.gap.is_none(),
        alerts_listed: snapshot.security_alerts.gap.is_none(),
        has_paid_threat_detection_plan,
        total_alerts,
        closed_alerts,
        unclassified_alerts,
        corrupt_timestamp_alerts,
        open_buckets: open_map.into_values().collect(),
    };

    let outcome = if count_overflow {
        Outcome::InsufficientEvidence
    } else {
        defender_alerts_outcome(&inputs, settings, as_of)
    };
    match outcome {
        Outcome::Failed => eval.fail(),
        Outcome::InsufficientEvidence => eval.undecided(),
        Outcome::Passed | Outcome::NotApplicable => {}
    }

    // Record missing required settings AFTER setting `eval.outcome` so `note_setting_not_set`
    // attaches `CoverageReason::SettingNotSet` and `blocking_settings` only when the outcome is
    // `InsufficientEvidence` (matching portable replay invariants).
    if min_severity.is_none() {
        eval.missing_setting(&MINIMUM_SEVERITY);
    }
    if high_sla.is_none() {
        eval.missing_setting(&HIGH_TRIAGE_SLA_HOURS);
    }
    if min_severity.is_some_and(|s| s.includes(AlertSeverity::Medium)) && medium_sla.is_none() {
        eval.missing_setting(&MEDIUM_TRIAGE_SLA_HOURS);
    }
    if min_severity.is_some_and(|s| s.includes(AlertSeverity::Low)) && low_sla.is_none() {
        eval.missing_setting(&LOW_TRIAGE_SLA_HOURS);
    }

    let read_at = as_of.to_rfc3339();
    let plans_detail = if has_paid_threat_detection_plan {
        let names: Vec<&str> = paid_plans.values().map(String::as_str).collect();
        format!(
            "Paid Microsoft Defender for Cloud threat-detection plans enabled (Standard): {}.",
            names.join(", ")
        )
    } else if cloud_posture_standard {
        "Zero paid Microsoft Defender for Cloud threat-detection workload plans are on pricingTier Standard (only posture-only CloudPosture is Standard), so runtime alert coverage cannot be confirmed.".to_owned()
    } else if snapshot.pricings.gap.is_some() {
        "No paid Microsoft Defender for Cloud threat-detection workload plan was confirmed because Defender pricing configuration could not be read in full.".to_owned()
    } else {
        "Zero paid Microsoft Defender for Cloud threat-detection workload plans are on pricingTier Standard, so alert triage coverage cannot be confirmed.".to_owned()
    };
    eval.fact(
        "defender-threat-detection-plans".to_owned(),
        "Defender threat detection",
        plans_detail,
    );

    let open_summary = if inputs.open_buckets.is_empty() {
        "none".to_owned()
    } else {
        inputs
            .open_buckets
            .iter()
            .map(|b| format!("{}/{}={}", b.severity, b.status, b.count))
            .collect::<Vec<_>>()
            .join(", ")
    };
    eval.fact(
        "defender-alerts-summary".to_owned(),
        "Defender security alerts summary",
        format!(
            "Evaluated {} security alert(s) at {read_at}: open ({open_summary}), resolved={resolved_alerts}, dismissed={dismissed_alerts}, overdue={}, unclassified={unclassified_alerts}, corrupt/missing timestamp={corrupt_timestamp_alerts}.",
            inputs.total_alerts,
            overdue_alerts.len()
        ),
    );

    // Order trimmable rows deterministically: failing (overdue) first by highest severity and
    // oldest timestamp, then undecided (unclassified / corrupt timestamp).
    overdue_alerts.sort_by(|a, b| {
        (
            Reverse(a.severity),
            a.generated_at,
            a.system_alert_id.to_ascii_lowercase(),
        )
            .cmp(&(
                Reverse(b.severity),
                b.generated_at,
                b.system_alert_id.to_ascii_lowercase(),
            ))
    });
    undecided_alerts.sort_by(|a, b| a.base_key.cmp(&b.base_key));

    let mut seen_obs_keys: HashSet<String> = HashSet::new();
    for overdue in overdue_alerts {
        let key = unique_obs_key(
            &mut seen_obs_keys,
            format!("alert-overdue-{}", overdue.base_key),
        );
        let age_hours = format_age_hours(overdue.generated_at, as_of);
        let sla_label = match overdue.status {
            AlertStatus::InProgress => format!("InProgress SLA {}h", overdue.sla_hours),
            AlertStatus::Active | AlertStatus::Resolved | AlertStatus::Dismissed => {
                format!("SLA {}h", overdue.sla_hours)
            }
        };
        eval.trimmable_fact(
            key,
            "Overdue security alert",
            format!(
                "systemAlertId={}; alertDisplayName={}; alertType={}; severity={}; status={}; compromisedEntity={}; resourceIdentifiers={}; timeGeneratedUtc={}; ageHours={} ({}); readAt={read_at}.",
                overdue.system_alert_id,
                overdue.display_name,
                overdue.alert_type,
                overdue.severity.display_str(),
                overdue.status.display_str(),
                overdue.compromised_entity,
                overdue.resource_identifiers,
                overdue.generated_at.to_rfc3339(),
                age_hours,
                sla_label,
            ),
        );
    }

    for undecided in undecided_alerts {
        let key = unique_obs_key(
            &mut seen_obs_keys,
            format!("alert-undecided-{}", undecided.base_key),
        );
        eval.trimmable_fact(
            key,
            "Unreadable security alert",
            format!(
                "systemAlertId={}; alertDisplayName={}; reason={}; readAt={read_at}.",
                undecided.system_alert_id, undecided.display_name, undecided.reason,
            ),
        );
    }

    eval.settings = Some(settings.clone());
    let judged = if count_overflow {
        DefenderAlertsJudged::Unreadable
    } else {
        DefenderAlertsJudged::Evaluated(inputs)
    };
    eval.judged = Some(to_judged_value(&judged));
    eval
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use chrono::Duration as ChronoDuration;
    use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, portable::digest};
    use reqwest::StatusCode;
    use serde_json::json;
    use tokio::time::Instant;

    use super::*;
    use crate::{
        azure::{
            Parameters,
            collect::{self, Refusal, Subscription},
            rules::{self, EssentialEightSettings},
            source::{Arm, Fetch, Listing, RESOURCE_MANAGER, SourceError, classify, list_all},
        },
        connector_contract::{CheckResult, CoverageReason, CoverageState, portable},
        test_settings::{State, Value as SettingValue},
    };

    const WORKSPACE: &str = "northwind";
    const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    const SUBSCRIPTION: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn settings_with(
        min_severity: Option<&str>,
        high_hours: Option<&str>,
        medium_hours: Option<&str>,
        low_hours: Option<&str>,
        in_progress_hours: Option<&str>,
    ) -> Settings {
        let mut s = Settings::defaults(PARAMETERS.parameters);
        if let Some(val) = min_severity {
            s = s.with_for(
                PARAMETERS.parameters,
                MINIMUM_SEVERITY.key,
                SettingValue::Label {
                    label: val.to_owned(),
                },
            );
        }
        if let Some(val) = high_hours {
            s = s.with_for(
                PARAMETERS.parameters,
                HIGH_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: val.to_owned(),
                },
            );
        }
        if let Some(val) = medium_hours {
            s = s.with_for(
                PARAMETERS.parameters,
                MEDIUM_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: val.to_owned(),
                },
            );
        }
        if let Some(val) = low_hours {
            s = s.with_for(
                PARAMETERS.parameters,
                LOW_TRIAGE_SLA_HOURS.key,
                SettingValue::Label {
                    label: val.to_owned(),
                },
            );
        }
        if let Some(val) = in_progress_hours {
            s = s.with_for(
                PARAMETERS.parameters,
                MAX_IN_PROGRESS_HOURS.key,
                SettingValue::Label {
                    label: val.to_owned(),
                },
            );
        }
        s
    }

    fn standard_vm_pricings() -> Listing {
        Listing {
            items: vec![
                json!({
                    "name": "VirtualMachines",
                    "properties": { "pricingTier": "Standard" }
                }),
                json!({
                    "name": "StorageAccounts",
                    "properties": { "pricingTier": "Free" }
                }),
            ],
            gap: None,
        }
    }

    fn free_pricings() -> Listing {
        Listing {
            items: vec![
                json!({
                    "name": "VirtualMachines",
                    "properties": { "pricingTier": "Free" }
                }),
                json!({
                    "name": "StorageAccounts",
                    "properties": { "pricingTier": "Free" }
                }),
            ],
            gap: None,
        }
    }

    fn alert_json(
        id: &str,
        display_name: &str,
        alert_type: &str,
        severity: &str,
        status: &str,
        entity: &str,
        time_generated_utc: &str,
    ) -> Value {
        json!({
            "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Security/locations/eastus/alerts/{id}"),
            "name": id,
            "type": "Microsoft.Security/alerts",
            "properties": {
                "systemAlertId": id,
                "alertDisplayName": display_name,
                "alertType": alert_type,
                "severity": severity,
                "status": status,
                "compromisedEntity": entity,
                "resourceIdentifiers": [
                    {
                        "type": "AzureResource",
                        "azureResourceId": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/{entity}")
                    }
                ],
                "timeGeneratedUtc": time_generated_utc
            }
        })
    }

    fn snapshot_with(pricings: Listing, security_alerts: Listing) -> Snapshot {
        let mut snapshot = Snapshot::refused(
            Subscription {
                id: SUBSCRIPTION.to_owned(),
                name: "Northwind Production".to_owned(),
            },
            Refusal::OtherTenant,
        );
        snapshot.refusal = None;
        snapshot.pricings = pricings;
        snapshot.security_alerts = security_alerts;
        snapshot
    }

    fn run_check(snapshot: &Snapshot, settings: Settings, now: DateTime<Utc>) -> CheckResult {
        let mut e8 = EssentialEightSettings::defaults();
        e8.defender_alerts = settings;
        let started_at = now - ChronoDuration::seconds(5);
        rules::results(
            WORKSPACE,
            snapshot,
            &Parameters::default(),
            &e8,
            started_at,
            now,
        )
        .into_iter()
        .find(|result| result.collection().rule.id == RULE.id)
        .expect("azure-defender-alerts-timely-triage check result")
    }

    fn assert_replays(result: &CheckResult) {
        let bundle = portable::export(WORKSPACE, result).expect("portable export");
        let bytes = serde_json::to_vec(&bundle).expect("serialize bundle");
        assert!(bytes.len() <= portable::MAX_BYTES);
        let expected_digest = digest(&bytes);
        let judges: Vec<Judge> = rules::JUDGES.to_vec();
        assert!(
            judges
                .iter()
                .any(|j| j.rule_id == RULE.id && j.rule_version == RULE.version),
            "azure::rules::JUDGES must register defender_alerts::JUDGE"
        );
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected_digest, rules::RULES, &judges)
                .expect("offline replay must succeed");
        assert_eq!(verified.outcome, result.outcome());
    }

    #[test]
    fn acceptance_1a_resolved_dismissed_and_within_sla_alerts_pass_and_replay() {
        let now = fixed_now();
        let alerts = Listing {
            items: vec![
                // Old Resolved High alert -> closed, ignored for overdue.
                alert_json(
                    "alert-resolved-old",
                    "Resolved High alert",
                    "VM_Resolved",
                    "High",
                    "Resolved",
                    "vm-01",
                    &(now - ChronoDuration::hours(240)).to_rfc3339(),
                ),
                // Old Dismissed Medium alert -> closed, ignored for overdue.
                alert_json(
                    "alert-dismissed-old",
                    "Dismissed Medium alert",
                    "VM_FalsePositive",
                    "Medium",
                    "Dismissed",
                    "vm-02",
                    &(now - ChronoDuration::hours(120)).to_rfc3339(),
                ),
                // Active High alert exactly at SLA boundary (4h) -> within SLA.
                alert_json(
                    "alert-high-boundary",
                    "Fresh High alert",
                    "VM_FreshHigh",
                    "High",
                    "Active",
                    "vm-03",
                    &(now - ChronoDuration::hours(4)).to_rfc3339(),
                ),
                // Active Medium alert within 24h SLA.
                alert_json(
                    "alert-medium-fresh",
                    "Fresh Medium alert",
                    "VM_FreshMedium",
                    "Medium",
                    "Active",
                    "vm-04",
                    &(now - ChronoDuration::hours(12)).to_rfc3339(),
                ),
                // InProgress High alert within optional 48h investigation SLA.
                alert_json(
                    "alert-inprogress-ok",
                    "Investigating High alert",
                    "VM_Investigating",
                    "High",
                    "InProgress",
                    "vm-05",
                    &(now - ChronoDuration::hours(36)).to_rfc3339(),
                ),
                // Old Low alert below minimum_severity=Medium -> out of scope.
                alert_json(
                    "alert-low-old",
                    "Old Low alert",
                    "VM_Low",
                    "Low",
                    "Active",
                    "vm-06",
                    &(now - ChronoDuration::hours(500)).to_rfc3339(),
                ),
            ],
            gap: None,
        };
        let snapshot = snapshot_with(standard_vm_pricings(), alerts);
        let settings = settings_with(Some("Medium"), Some("4"), Some("24"), None, Some("48"));

        let result = run_check(&snapshot, settings, now);
        assert_eq!(result.outcome(), Outcome::Passed);
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
        assert!(result.blocking_settings().is_empty());
        assert_replays(&result);
    }

    #[test]
    fn acceptance_1b_active_high_alert_older_than_sla_fails_with_full_evidence_and_replays() {
        let now = fixed_now();
        let generated_at = now - ChronoDuration::hours(6) - ChronoDuration::minutes(30);
        let alerts = Listing {
            items: vec![alert_json(
                "2517566642466799999_high-01",
                "Suspicious PowerShell execution",
                "VM_SuspiciousPowerShell",
                "High",
                "Active",
                "prod-vm-01",
                &generated_at.to_rfc3339(),
            )],
            gap: None,
        };
        let snapshot = snapshot_with(standard_vm_pricings(), alerts);
        let settings = settings_with(Some("High"), Some("4"), None, None, None);

        let result = run_check(&snapshot, settings, now);
        assert_eq!(result.outcome(), Outcome::Failed);
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );

        let overdue_obs = result
            .observations()
            .iter()
            .find(|obs| obs.label == "Overdue security alert")
            .expect("overdue alert observation");
        for expected in [
            "systemAlertId=2517566642466799999_high-01",
            "alertDisplayName=Suspicious PowerShell execution",
            "alertType=VM_SuspiciousPowerShell",
            "severity=High",
            "status=Active",
            "compromisedEntity=prod-vm-01",
            "resourceIdentifiers=/subscriptions/",
            &format!("timeGeneratedUtc={}", generated_at.to_rfc3339()),
            "ageHours=6.5h (SLA 4h)",
            &format!("readAt={}", now.to_rfc3339()),
        ] {
            assert!(
                overdue_obs.detail.contains(expected),
                "missing `{expected}` in overdue detail: {}",
                overdue_obs.detail
            );
        }
        assert_replays(&result);
    }

    #[test]
    fn acceptance_1c_in_progress_alert_exceeding_optional_investigation_sla_fails_and_passes_when_unset()
     {
        let now = fixed_now();
        let generated_at = now - ChronoDuration::hours(50);
        let mut inprog = alert_json(
            "inprog-high-01",
            "Credential access investigation",
            "VM_CredAccess",
            "High",
            "InProgress",
            "prod-vm-02",
            &generated_at.to_rfc3339(),
        );
        inprog["properties"]["resourceIdentifiers"] = json!([
            {
                "type": "LogAnalytics",
                "workspaceId": "ws-11111111-2222-3333-4444-555555555555",
                "agentId": "agent-42"
            }
        ]);
        let alerts = Listing {
            items: vec![inprog],
            gap: None,
        };
        let snapshot = snapshot_with(standard_vm_pricings(), alerts);

        // With optional max_in_progress_hours = 48 -> Fails.
        let with_cap = settings_with(Some("High"), Some("4"), None, None, Some("48"));
        let failed = run_check(&snapshot, with_cap, now);
        assert_eq!(failed.outcome(), Outcome::Failed);
        let obs = failed
            .observations()
            .iter()
            .find(|o| o.label == "Overdue security alert")
            .expect("overdue InProgress observation");
        assert!(obs.detail.contains("status=InProgress"));
        assert!(obs.detail.contains("ageHours=50h (InProgress SLA 48h)"));
        assert!(obs.detail.contains(
            "resourceIdentifiers=LogAnalytics:ws-11111111-2222-3333-4444-555555555555/agent-42"
        ));
        assert_replays(&failed);

        // With max_in_progress_hours unset -> Passes (alert is already triaged into InProgress).
        let without_cap = settings_with(Some("High"), Some("4"), None, None, None);
        let passed = run_check(&snapshot, without_cap, now);
        assert_eq!(passed.outcome(), Outcome::Passed);
        assert_replays(&passed);
    }

    #[test]
    fn acceptance_1d_zero_paid_defender_plans_or_cloud_posture_only_is_insufficient_evidence() {
        let now = fixed_now();
        let settings = settings_with(Some("High"), Some("4"), None, None, None);

        // All plans Free -> InsufficientEvidence (never pass).
        let free_snap = snapshot_with(free_pricings(), Listing::default());
        let free_res = run_check(&free_snap, settings.clone(), now);
        assert_eq!(free_res.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            free_res.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_replays(&free_res);

        // Only CloudPosture (CSPM) on Standard, workload plans Free -> still InsufficientEvidence.
        let cspm_only = Listing {
            items: vec![
                json!({
                    "name": "CloudPosture",
                    "properties": { "pricingTier": "Standard" }
                }),
                json!({
                    "name": "VirtualMachines",
                    "properties": { "pricingTier": "Free" }
                }),
            ],
            gap: None,
        };
        let cspm_snap = snapshot_with(cspm_only, Listing::default());
        let cspm_res = run_check(&cspm_snap, settings.clone(), now);
        assert_eq!(cspm_res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            cspm_res
                .observations()
                .iter()
                .any(|o| o.detail.contains("CloudPosture"))
        );
        assert_replays(&cspm_res);

        // Deprecated Standard plan alone -> InsufficientEvidence.
        let deprecated_only = Listing {
            items: vec![json!({
                "name": "Dns",
                "properties": { "pricingTier": "Standard", "deprecated": true }
            })],
            gap: None,
        };
        let dep_snap = snapshot_with(deprecated_only, Listing::default());
        let dep_res = run_check(&dep_snap, settings, now);
        assert_eq!(dep_res.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&dep_res);
    }

    #[test]
    fn acceptance_1e_unset_sla_thresholds_record_insufficient_evidence_and_blocking_settings() {
        let now = fixed_now();
        let snapshot = snapshot_with(standard_vm_pricings(), Listing::default());

        // All parameters unset (fresh workspace default).
        let unset_all = Settings::defaults(PARAMETERS.parameters);
        for setting in unset_all.all() {
            assert_eq!(
                setting.state,
                State::Unset,
                "parameter {} must default to Unset (zero invented numbers)",
                setting.key
            );
        }
        let res_all = run_check(&snapshot, unset_all, now);
        assert_eq!(res_all.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            res_all.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet]
        );
        assert_eq!(
            res_all.blocking_settings(),
            [MINIMUM_SEVERITY.key, HIGH_TRIAGE_SLA_HOURS.key]
        );
        assert_replays(&res_all);

        // minimum_severity = Low requires High, Medium, and Low SLAs.
        let missing_low = settings_with(Some("Low"), Some("4"), Some("24"), None, None);
        let res_low = run_check(&snapshot, missing_low, now);
        assert_eq!(res_low.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(res_low.blocking_settings(), [LOW_TRIAGE_SLA_HOURS.key]);
        assert_replays(&res_low);

        // minimum_severity = Medium requires High and Medium SLAs.
        let missing_medium = settings_with(Some("Medium"), Some("4"), None, None, None);
        let res_med = run_check(&snapshot, missing_medium, now);
        assert_eq!(res_med.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(res_med.blocking_settings(), [MEDIUM_TRIAGE_SLA_HOURS.key]);
        assert_replays(&res_med);
    }

    #[test]
    fn acceptance_2_errors_gaps_and_corrupt_timestamps_never_pass() {
        let now = fixed_now();
        let settings = settings_with(Some("High"), Some("4"), None, None, None);

        // Error classification: expired credential != missing permission, unknown 403 != permission.
        assert_eq!(
            classify(
                StatusCode::FORBIDDEN,
                &json!({ "error": { "code": "AuthorizationFailed" } })
            ),
            SourceError::PermissionDenied
        );
        assert_eq!(
            classify(
                StatusCode::UNAUTHORIZED,
                &json!({ "error": { "code": "ExpiredAuthenticationToken" } })
            ),
            SourceError::CredentialExpired
        );
        assert_eq!(
            classify(
                StatusCode::FORBIDDEN,
                &json!({ "error": { "code": "UnknownCustomCode" } })
            ),
            SourceError::Unavailable
        );

        // 403 PermissionDenied -> InsufficientEvidence + MissingPermission.
        let denied = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: Vec::new(),
                gap: Some(SourceError::PermissionDenied),
            },
        );
        let res_403 = run_check(&denied, settings.clone(), now);
        assert_eq!(res_403.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            res_403.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        assert_replays(&res_403);

        // 401 CredentialExpired -> SourceUnavailable, NOT MissingPermission!
        let expired = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: Vec::new(),
                gap: Some(SourceError::CredentialExpired),
            },
        );
        let res_401 = run_check(&expired, settings.clone(), now);
        assert_eq!(res_401.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            res_401.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        assert_replays(&res_401);

        // 429 RateLimited -> InsufficientEvidence + RateLimit.
        let throttled = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: Vec::new(),
                gap: Some(SourceError::RateLimited),
            },
        );
        let res_429 = run_check(&throttled, settings.clone(), now);
        assert_eq!(res_429.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            res_429.collection().coverage.reasons(),
            &[CoverageReason::RateLimit]
        );
        assert_replays(&res_429);

        // Truncated nextLink PaginationGap -> InsufficientEvidence + PaginationGap.
        let truncated = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_json(
                    "fresh-page1",
                    "Fresh alert on page 1",
                    "VM_Fresh",
                    "High",
                    "Active",
                    "vm-1",
                    &(now - ChronoDuration::hours(1)).to_rfc3339(),
                )],
                gap: Some(SourceError::PaginationGap),
            },
        );
        let res_trunc = run_check(&truncated, settings.clone(), now);
        assert_eq!(res_trunc.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            res_trunc.collection().coverage.state(),
            CoverageState::Partial
        );
        assert_eq!(
            res_trunc.collection().coverage.reasons(),
            &[CoverageReason::PaginationGap]
        );
        assert_replays(&res_trunc);

        // Unparseable timeGeneratedUtc -> InsufficientEvidence.
        let unparseable = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_json(
                    "bad-ts-01",
                    "Corrupt timestamp alert",
                    "VM_CorruptTs",
                    "High",
                    "Active",
                    "vm-1",
                    "not-a-timestamp",
                )],
                gap: None,
            },
        );
        let res_ts = run_check(&unparseable, settings.clone(), now);
        assert_eq!(res_ts.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&res_ts);

        // Future timeGeneratedUtc (> read time) -> InsufficientEvidence.
        let future_ts = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_json(
                    "future-ts-01",
                    "Future timestamp alert",
                    "VM_FutureTs",
                    "High",
                    "Active",
                    "vm-1",
                    &(now + ChronoDuration::hours(1)).to_rfc3339(),
                )],
                gap: None,
            },
        );
        let res_future = run_check(&future_ts, settings.clone(), now);
        assert_eq!(res_future.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&res_future);

        // Unrecognized alert status -> InsufficientEvidence.
        let bad_status = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_json(
                    "unknown-status-01",
                    "Future status enum",
                    "VM_NewStatus",
                    "High",
                    "SuppressedByPolicy",
                    "vm-1",
                    &(now - ChronoDuration::hours(1)).to_rfc3339(),
                )],
                gap: None,
            },
        );
        let res_status = run_check(&bad_status, settings.clone(), now);
        assert_eq!(res_status.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&res_status);

        // Refused subscription -> InsufficientEvidence and replays offline via unreadable_replay.
        let refused = Snapshot::refused(
            Subscription {
                id: SUBSCRIPTION.to_owned(),
                name: SUBSCRIPTION.to_owned(),
            },
            Refusal::Unreadable(SourceError::PermissionDenied),
        );
        let res_refused = run_check(&refused, settings, now);
        assert_eq!(res_refused.outcome(), Outcome::InsufficientEvidence);
        assert_replays(&res_refused);
    }

    #[test]
    fn acceptance_3_tampered_receipts_and_overflowing_counts_are_rejected_offline() {
        let now = fixed_now();
        let snapshot = snapshot_with(standard_vm_pricings(), Listing::default());
        let settings = settings_with(Some("High"), Some("4"), None, None, None);
        let passed = run_check(&snapshot, settings, now);
        assert_eq!(passed.outcome(), Outcome::Passed);
        let judges: Vec<Judge> = rules::JUDGES.to_vec();

        // Tampering outcome Passed -> Failed fails replay.
        let mut wrong_outcome = portable::export(WORKSPACE, &passed).unwrap();
        wrong_outcome.record["outcome"] = json!("failed");
        assert!(wrong_outcome.replay_judged(rules::RULES, &judges).is_err());

        // Tampering judged counts to overflow usize::MAX is rejected by consistent().
        let overflow_inputs = DefenderAlertsInputs {
            pricings_listed: true,
            alerts_listed: true,
            has_paid_threat_detection_plan: true,
            total_alerts: 1,
            closed_alerts: usize::MAX,
            unclassified_alerts: 1,
            corrupt_timestamp_alerts: 0,
            open_buckets: Vec::new(),
        };
        assert!(!overflow_inputs.consistent(now));

        // Unsorted open_buckets are rejected by consistent().
        let unsorted_inputs = DefenderAlertsInputs {
            pricings_listed: true,
            alerts_listed: true,
            has_paid_threat_detection_plan: true,
            total_alerts: 2,
            closed_alerts: 0,
            unclassified_alerts: 0,
            corrupt_timestamp_alerts: 0,
            open_buckets: vec![
                AlertBucketSummary {
                    severity: "medium".to_owned(),
                    status: "active".to_owned(),
                    count: 1,
                    oldest_time_generated_utc: now - ChronoDuration::hours(1),
                    newest_time_generated_utc: now - ChronoDuration::hours(1),
                },
                AlertBucketSummary {
                    severity: "high".to_owned(),
                    status: "active".to_owned(),
                    count: 1,
                    oldest_time_generated_utc: now - ChronoDuration::hours(1),
                    newest_time_generated_utc: now - ChronoDuration::hours(1),
                },
            ],
        };
        assert!(!unsorted_inputs.consistent(now));

        // Non-conforming setting (e.g., invalid minimum_severity) fails replay judge.
        let bad_settings = Settings::new(vec![test_settings::Setting {
            key: MINIMUM_SEVERITY.key.to_owned(),
            label: MINIMUM_SEVERITY.label.to_owned(),
            state: State::Operator {
                value: SettingValue::Label {
                    label: "Critical".to_owned(),
                },
            },
        }]);
        let judged_payload = to_judged_value(&DefenderAlertsJudged::Unreadable);
        assert!(
            judge_defender_alerts(&Judged {
                settings: bad_settings,
                judged: &judged_payload,
                finished_at: now,
            })
            .is_none()
        );
    }

    #[test]
    fn acceptance_4_and_5_normalization_checked_arithmetic_trimming_and_no_secret_leak() {
        let now = fixed_now();

        // Normalization: whitespace and mixed case on minimum_severity normalize to lowercase.
        let raw_sev = SettingValue::Label {
            label: "  MeDiUm  ".to_owned(),
        };
        assert!(MINIMUM_SEVERITY.accepts(&raw_sev));
        assert_eq!(
            MINIMUM_SEVERITY.normalized(raw_sev),
            SettingValue::Label {
                label: "medium".to_owned()
            }
        );
        assert!(!MINIMUM_SEVERITY.accepts(&SettingValue::Label {
            label: "Informational".to_owned(),
        }));
        assert!(!HIGH_TRIAGE_SLA_HOURS.accepts(&SettingValue::Label {
            label: "0".to_owned(),
        }));
        assert!(!HIGH_TRIAGE_SLA_HOURS.accepts(&SettingValue::Label {
            label: "04".to_owned(),
        }));
        assert!(HIGH_TRIAGE_SLA_HOURS.accepts(&SettingValue::Label {
            label: u32::MAX.to_string(),
        }));

        // Checked arithmetic with u32::MAX hours does not overflow or falsely fail.
        let max_sla = settings_with(
            Some("High"),
            Some(&u32::MAX.to_string()),
            None,
            None,
            Some(&u32::MAX.to_string()),
        );
        let canary_secrets = [
            "SUPER_SECRET_AZURE_TOKEN_DO_NOT_LEAK",
            "BEARER_SECRET_VALUE_999",
            "SECRET_DESCRIPTION_CANARY_42",
            "SECRET_SUPPORTING_EVIDENCE_CANARY_77",
        ];
        let inject_canaries = |alert: &mut Value| {
            alert["properties"]["extendedProperties"] = json!({
                "clientSecret": canary_secrets[0]
            });
            alert["properties"]["entities"] = json!([{
                "type": "account",
                "token": canary_secrets[1]
            }]);
            alert["properties"]["description"] = json!(canary_secrets[2]);
            alert["properties"]["supportingEvidence"] = json!({
                "rawPayload": canary_secrets[3]
            });
        };
        let assert_no_secret_leak = |result: &CheckResult| {
            let bundle = portable::export(WORKSPACE, result).expect("portable export");
            let serialized = serde_json::to_string(&bundle).expect("serialize bundle");
            for secret in canary_secrets {
                assert!(
                    !serialized.contains(secret),
                    "canary secret `{secret}` leaked into exported receipt"
                );
            }
        };

        let mut alert_with_secret = alert_json(
            "secret-leak-check",
            "Suspicious login",
            "VM_Login",
            "High",
            "Active",
            "vm-sec-01",
            &(now - ChronoDuration::hours(10)).to_rfc3339(),
        );
        // Untrusted extra fields holding synthetic credentials must NEVER enter observations or
        // receipts, including when overdue or unreadable alert observations are emitted.
        inject_canaries(&mut alert_with_secret);
        let snap_secret = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_with_secret],
                gap: None,
            },
        );
        let res_max = run_check(&snap_secret, max_sla, now);
        assert_eq!(res_max.outcome(), Outcome::Passed);
        assert_no_secret_leak(&res_max);
        assert_replays(&res_max);

        // Overdue alert (10h > 4h SLA) emits "Overdue security alert" without leaking canaries.
        let res_overdue = run_check(
            &snap_secret,
            settings_with(Some("High"), Some("4"), None, None, None),
            now,
        );
        assert_eq!(res_overdue.outcome(), Outcome::Failed);
        assert!(
            res_overdue
                .observations()
                .iter()
                .any(|o| o.label == "Overdue security alert")
        );
        assert_no_secret_leak(&res_overdue);
        assert_replays(&res_overdue);

        // Unreadable alert (unrecognized status) emits "Unreadable security alert" without leaking
        // canaries.
        let mut unreadable_with_secret = alert_json(
            "secret-leak-unreadable",
            "Unreadable alert with secrets",
            "VM_Unreadable",
            "High",
            "SuppressedByPolicy",
            "vm-sec-02",
            &(now - ChronoDuration::hours(1)).to_rfc3339(),
        );
        inject_canaries(&mut unreadable_with_secret);
        let snap_unreadable = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![unreadable_with_secret],
                gap: None,
            },
        );
        let res_unreadable = run_check(
            &snap_unreadable,
            settings_with(Some("High"), Some("4"), None, None, None),
            now,
        );
        assert_eq!(res_unreadable.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res_unreadable
                .observations()
                .iter()
                .any(|o| o.label == "Unreadable security alert")
        );
        assert_no_secret_leak(&res_unreadable);
        assert_replays(&res_unreadable);

        // Large backlog of overdue alerts trims cleanly to fit portable::MAX_BYTES and replays.
        let many_alerts: Vec<Value> = (0..400i64)
            .map(|i| {
                alert_json(
                    &format!("bulk-overdue-{i:04}"),
                    "Suspicious lateral movement detected on production compute workload",
                    "VM_LateralMovement",
                    "High",
                    "Active",
                    &format!("prod-worker-node-{i:04}"),
                    &(now - ChronoDuration::hours(10 + i)).to_rfc3339(),
                )
            })
            .collect();
        let bulk_snap = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: many_alerts,
                gap: None,
            },
        );
        let bulk_res = run_check(
            &bulk_snap,
            settings_with(Some("High"), Some("4"), None, None, None),
            now,
        );
        assert_eq!(bulk_res.outcome(), Outcome::Failed);
        assert!(portable::fits(WORKSPACE, &bulk_res));
        assert_replays(&bulk_res);
    }

    #[test]
    fn omitted_alert_status_defaults_to_active_per_microsoft_alerts_api_2022_01_01() {
        // Microsoft Defender for Cloud 2022-01-01/alerts.json Swagger
        // (`Microsoft.Security/stable/2022-01-01/alerts.json`,
        // <https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list>) defaults an
        // omitted or null `status` property to `Active`, while explicit empty, unrecognized, or
        // non-string values remain unclassified (`InsufficientEvidence`).
        let now = fixed_now();
        let settings = settings_with(Some("High"), Some("4"), None, None, None);

        // Omitted `status` older than the 4h SLA -> Failed with Overdue security alert (Active).
        let mut overdue_omitted = alert_json(
            "omitted-status-overdue",
            "Suspicious process without status field",
            "VM_OmittedStatus",
            "High",
            "Active",
            "vm-omitted-01",
            &(now - ChronoDuration::hours(6)).to_rfc3339(),
        );
        overdue_omitted["properties"]
            .as_object_mut()
            .expect("properties object")
            .remove("status");
        let snap_overdue = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![overdue_omitted],
                gap: None,
            },
        );
        let res_overdue = run_check(&snap_overdue, settings.clone(), now);
        assert_eq!(res_overdue.outcome(), Outcome::Failed);
        let obs = res_overdue
            .observations()
            .iter()
            .find(|o| o.label == "Overdue security alert")
            .expect("overdue observation for omitted status");
        assert!(obs.detail.contains("systemAlertId=omitted-status-overdue"));
        assert!(obs.detail.contains("status=Active"));
        assert_replays(&res_overdue);

        // Explicit null `status` older than the 4h SLA -> defaults to Active and Fails.
        let mut overdue_null = alert_json(
            "null-status-overdue",
            "Suspicious process with null status",
            "VM_NullStatus",
            "High",
            "Active",
            "vm-null-01",
            &(now - ChronoDuration::hours(6)).to_rfc3339(),
        );
        overdue_null["properties"]["status"] = Value::Null;
        let snap_null = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![overdue_null],
                gap: None,
            },
        );
        let res_null = run_check(&snap_null, settings.clone(), now);
        assert_eq!(res_null.outcome(), Outcome::Failed);
        let obs = res_null
            .observations()
            .iter()
            .find(|o| o.label == "Overdue security alert")
            .expect("overdue observation for null status");
        assert!(obs.detail.contains("status=Active"));
        assert_replays(&res_null);

        // Omitted `status` within the 4h SLA -> Passed.
        let mut fresh_omitted = alert_json(
            "omitted-status-fresh",
            "Fresh alert without status field",
            "VM_OmittedFresh",
            "High",
            "Active",
            "vm-omitted-02",
            &(now - ChronoDuration::hours(2)).to_rfc3339(),
        );
        fresh_omitted["properties"]
            .as_object_mut()
            .expect("properties object")
            .remove("status");
        let snap_fresh = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![fresh_omitted],
                gap: None,
            },
        );
        let res_fresh = run_check(&snap_fresh, settings.clone(), now);
        assert_eq!(res_fresh.outcome(), Outcome::Passed);
        assert_replays(&res_fresh);

        // Explicit empty string `status: ""` -> InsufficientEvidence (unclassified).
        let snap_empty = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_json(
                    "empty-status-01",
                    "Empty status alert",
                    "VM_EmptyStatus",
                    "High",
                    "",
                    "vm-empty-01",
                    &(now - ChronoDuration::hours(1)).to_rfc3339(),
                )],
                gap: None,
            },
        );
        let res_empty = run_check(&snap_empty, settings.clone(), now);
        assert_eq!(res_empty.outcome(), Outcome::InsufficientEvidence);
        let obs = res_empty
            .observations()
            .iter()
            .find(|o| o.label == "Unreadable security alert")
            .expect("unreadable observation for empty status");
        assert!(obs.detail.contains("reason=unrecognized alert status"));
        assert_replays(&res_empty);

        // Explicit unrecognized status `"SuppressedByPolicy"` -> InsufficientEvidence.
        let snap_unknown = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![alert_json(
                    "suppressed-status-01",
                    "Unrecognized status alert",
                    "VM_UnknownStatus",
                    "High",
                    "SuppressedByPolicy",
                    "vm-unknown-01",
                    &(now - ChronoDuration::hours(1)).to_rfc3339(),
                )],
                gap: None,
            },
        );
        let res_unknown = run_check(&snap_unknown, settings.clone(), now);
        assert_eq!(res_unknown.outcome(), Outcome::InsufficientEvidence);
        let obs = res_unknown
            .observations()
            .iter()
            .find(|o| o.label == "Unreadable security alert")
            .expect("unreadable observation for unknown status");
        assert!(obs.detail.contains("reason=unrecognized alert status"));
        assert_replays(&res_unknown);

        // Non-string JSON `status: 42` -> InsufficientEvidence (unclassified).
        let mut non_string = alert_json(
            "non-string-status-01",
            "Numeric status alert",
            "VM_NonStringStatus",
            "High",
            "Active",
            "vm-non-string-01",
            &(now - ChronoDuration::hours(1)).to_rfc3339(),
        );
        non_string["properties"]["status"] = json!(42);
        let snap_non_string = snapshot_with(
            standard_vm_pricings(),
            Listing {
                items: vec![non_string],
                gap: None,
            },
        );
        let res_non_string = run_check(&snap_non_string, settings, now);
        assert_eq!(res_non_string.outcome(), Outcome::InsufficientEvidence);
        let obs = res_non_string
            .observations()
            .iter()
            .find(|o| o.label == "Unreadable security alert")
            .expect("unreadable observation for non-string status");
        assert!(obs.detail.contains("reason=unrecognized alert status"));
        assert_replays(&res_non_string);
    }

    struct PagingMockFetch {
        responses: HashMap<String, Result<Value, SourceError>>,
    }

    impl Fetch for PagingMockFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.responses
                .get(&url)
                .cloned()
                .unwrap_or_else(|| Ok(json!({ "value": [] })))
        }

        async fn post_resource_graph(&self, _body: Value) -> Result<Value, SourceError> {
            Ok(json!({ "data": [] }))
        }
    }

    #[tokio::test]
    async fn collection_follows_next_link_and_catches_looping_pagination_on_alerts() {
        let now = fixed_now();
        let alerts_page1 = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Security/alerts?api-version={SECURITY_ALERTS_API}"
        );
        let alerts_page2 = format!("{alerts_page1}&$skiptoken=page-2");
        let sub_url = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}?api-version={}",
            collect::SUBSCRIPTIONS_API
        );
        let pricings_url = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Security/pricings?api-version={}",
            collect::PRICINGS_API
        );

        let mut responses = HashMap::new();
        responses.insert(
            sub_url.clone(),
            Ok(json!({
                "subscriptionId": SUBSCRIPTION,
                "displayName": "Northwind Prod",
                "tenantId": TENANT,
                "state": "Enabled"
            })),
        );
        responses.insert(
            pricings_url.clone(),
            Ok(json!({
                "value": [{
                    "name": "VirtualMachines",
                    "properties": { "pricingTier": "Standard" }
                }]
            })),
        );
        responses.insert(
            alerts_page1.clone(),
            Ok(json!({
                "value": [alert_json(
                    "page1-fresh",
                    "Fresh High alert",
                    "VM_Fresh",
                    "High",
                    "Active",
                    "vm-1",
                    &(now - ChronoDuration::hours(1)).to_rfc3339(),
                )],
                "nextLink": alerts_page2
            })),
        );
        responses.insert(
            alerts_page2.clone(),
            Ok(json!({
                "value": [alert_json(
                    "page2-overdue",
                    "Overdue High alert on page 2",
                    "VM_Overdue",
                    "High",
                    "Active",
                    "vm-2",
                    &(now - ChronoDuration::hours(12)).to_rfc3339(),
                )]
            })),
        );

        let snap = collect::snapshot(
            &PagingMockFetch { responses },
            SUBSCRIPTION,
            TENANT,
            &EssentialEightSettings::defaults(),
            now,
        )
        .await;
        assert_eq!(snap.security_alerts.gap, None);
        assert_eq!(snap.security_alerts.items.len(), 2);

        let res = run_check(
            &snap,
            settings_with(Some("High"), Some("4"), None, None, None),
            now,
        );
        assert_eq!(res.outcome(), Outcome::Failed);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.detail.contains("systemAlertId=page2-overdue"))
        );
        assert_replays(&res);

        // Looping nextLink -> PaginationGap -> InsufficientEvidence (never pass).
        let mut loop_responses = HashMap::new();
        loop_responses.insert(
            sub_url,
            Ok(json!({
                "subscriptionId": SUBSCRIPTION,
                "displayName": "Northwind Prod",
                "tenantId": TENANT,
                "state": "Enabled"
            })),
        );
        loop_responses.insert(
            pricings_url,
            Ok(json!({
                "value": [{
                    "name": "VirtualMachines",
                    "properties": { "pricingTier": "Standard" }
                }]
            })),
        );
        loop_responses.insert(
            alerts_page1.clone(),
            Ok(json!({
                "value": [],
                "nextLink": alerts_page1
            })),
        );
        let loop_snap = collect::snapshot(
            &PagingMockFetch {
                responses: loop_responses,
            },
            SUBSCRIPTION,
            TENANT,
            &EssentialEightSettings::defaults(),
            now,
        )
        .await;
        assert_eq!(
            loop_snap.security_alerts.gap,
            Some(SourceError::PaginationGap)
        );
        let loop_res = run_check(
            &loop_snap,
            settings_with(Some("High"), Some("4"), None, None, None),
            now,
        );
        assert_eq!(loop_res.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            loop_res.collection().coverage.reasons(),
            &[CoverageReason::PaginationGap]
        );
        assert_replays(&loop_res);
    }

    #[tokio::test]
    async fn arm_429_beyond_retry_budget_on_alerts_endpoint_records_rate_limit_insufficient_evidence()
     {
        let now = fixed_now();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let expected_attempts = (BACKOFF_DOUBLINGS as usize) + 2;

        let server = std::thread::spawn(move || {
            for _ in 0..expected_attempts {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let body = r#"{"error":{"code":"TooManyRequests","message":"throttled"}}"#;
                let response = format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let arm = Arm::new(
            reqwest::Client::new(),
            "test-bearer-token-redacted".to_owned(),
        )
        .with_arm_origin(&format!("http://{addr}"))
        .with_backoff_unit(Duration::from_millis(1))
        .with_deadline(Instant::now() + Duration::from_secs(10));

        let url = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Security/alerts?api-version={SECURITY_ALERTS_API}"
        );
        let listing = list_all(&arm, url).await;
        let _ = server.join();

        assert_eq!(listing.gap, Some(SourceError::RateLimited));
        assert_eq!(hits.load(Ordering::SeqCst), expected_attempts);

        let snap = snapshot_with(standard_vm_pricings(), listing);
        let res = run_check(
            &snap,
            settings_with(Some("High"), Some("4"), None, None, None),
            now,
        );
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::RateLimit]
        );
        let serialized = serde_json::to_string(&portable::export(WORKSPACE, &res).unwrap())
            .expect("serialize bundle");
        assert!(!serialized.contains("test-bearer-token-redacted"));
        assert_replays(&res);
    }
}
