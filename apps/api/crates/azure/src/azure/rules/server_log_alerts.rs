//! Azure Monitor Windows and Linux server log collection and scheduled alert check
//! (`azure-monitor-server-log-collection-and-alerts`, IAN-505).
//!
//! Evaluates running Azure Windows and Linux VMs (segmented into internet-facing for `ISM-1906`
//! and non-internet-facing for `ISM-1907`), their Azure Monitor Data Collection Rule (DCR)
//! associations and routed `windowsEventLogs` / `syslog` streams to Log Analytics workspaces
//! (including cross-subscription DCRs), and subscription Scheduled Query Rules (or operator-declared
//! Log Analytics workspaces onboarded to Microsoft Sentinel / an external SIEM).
//!
//! References:
//! - Azure Monitor Scheduled Query Rules — List By Subscription (`2021-08-01`):
//!   <https://learn.microsoft.com/en-us/rest/api/monitor/scheduledqueryrules/list-by-subscription>
//! - Azure Monitor Data Collection Rules (`2024-03-11`, `WindowsEventLogDataSource` & `SyslogDataSource`):
//!   <https://learn.microsoft.com/en-us/rest/api/monitor/data-collection-rules/create?view=rest-monitor-2024-03-11>
//! - Azure Resource Manager request throttling limits (250 bucket, 25 req/s subscription reads):
//!   <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling>

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Evaluation,
    essential_eight::{
        checked_inc, internet_facing_vm_ids, is_non_empty_lowercase, is_windows_vm, normalize,
        resource_key, strictly_sorted_unique, to_judged_value,
    },
    properties, rule, version,
};
use crate::{
    azure::{
        collect::{Snapshot, normalize_arm_id, resource_name},
        routes::action_matches,
        valid_guid,
    },
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::CatalogRule,
        portable::{Judge, Judged},
    },
    test_settings::{
        Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters, Settings,
        State,
    },
};

/// Azure Monitor Scheduled Query Rules REST API version (`List By Subscription`).
/// <https://learn.microsoft.com/en-us/rest/api/monitor/scheduledqueryrules/list-by-subscription>
pub const SCHEDULED_QUERY_RULES_API: &str = "2021-08-01";

const VIRTUAL_MACHINES_READ: &str = "Microsoft.Compute/virtualMachines/read";
const VM_INSTANCE_VIEW_READ: &str = "Microsoft.Compute/virtualMachines/instanceView/read";
const NETWORK_INTERFACES_READ: &str = "Microsoft.Network/networkInterfaces/read";
const PUBLIC_IPS_READ: &str = "Microsoft.Network/publicIPAddresses/read";
const LOAD_BALANCERS_READ: &str = "Microsoft.Network/loadBalancers/read";
const APPLICATION_GATEWAYS_READ: &str = "Microsoft.Network/applicationGateways/read";
const MONITOR_DCR_READ: &str = "Microsoft.Insights/dataCollectionRules/read";
const MONITOR_DCRA_READ: &str = "Microsoft.Insights/dataCollectionRuleAssociations/read";
const SCHEDULED_QUERY_RULES_READ: &str = "Microsoft.Insights/scheduledQueryRules/read";

/// Default Windows security event XPath required when `required_windows_event_xpaths` is unset
/// (IAN-505 spec; Azure Monitor DCR `WindowsEventLogDataSource`).
pub const DEFAULT_WINDOWS_EVENT_XPATHS: &[&str] = &["security!*"];

/// Default Linux syslog facilities required when `required_linux_syslog_facilities` is unset
/// (IAN-505 spec; Azure Monitor DCR `SyslogDataSource`).
pub const DEFAULT_LINUX_SYSLOG_FACILITIES: &[&str] = &["auth", "authpriv", "syslog"];

/// Documented Azure Monitor DCR `SyslogDataSource` `facilityNames` values
/// (<https://learn.microsoft.com/en-us/rest/api/monitor/data-collection-rules/create?view=rest-monitor-2024-03-11>).
pub const SYSLOG_FACILITIES: &[&str] = &[
    "alert", "audit", "auth", "authpriv", "clock", "cron", "daemon", "ftp", "kern", "local0",
    "local1", "local2", "local3", "local4", "local5", "local6", "local7", "lpr", "mail", "mark",
    "news", "nopri", "ntp", "syslog", "user", "uucp",
];

pub const RULE: RuleIdentity = rule(
    "azure-monitor-server-log-collection-and-alerts",
    "azure-monitor-server-log-collection-and-alerts@1",
    &[
        VIRTUAL_MACHINES_READ,
        VM_INSTANCE_VIEW_READ,
        NETWORK_INTERFACES_READ,
        PUBLIC_IPS_READ,
        LOAD_BALANCERS_READ,
        APPLICATION_GATEWAYS_READ,
        MONITOR_DCR_READ,
        MONITOR_DCRA_READ,
        SCHEDULED_QUERY_RULES_READ,
    ],
    "Azure Monitor server log collection and alerts",
    "Azure Windows and Linux servers forward security logs to Log Analytics with active alert rules.",
);

pub const CATALOG: CatalogRule = CatalogRule {
    rule: RULE,
    resource_scope: "Running Windows and Linux virtual machines (internet-facing and non-internet-facing), their Azure Monitor Data Collection Rule associations and Data Collection Rules (local and cross-subscription), and subscription Scheduled Query Rules.",
    how_to_fix: "Associate every running Windows VM with a Data Collection Rule routing the required Windows security event XPaths (default Security!*) and every running Linux VM with a Data Collection Rule routing the required syslog facilities (default auth, authpriv, syslog) to a Log Analytics workspace. Configure either Required Scheduled Query Rule names or patterns (required_scheduled_query_rules) with enabled rules targeting those workspaces and notifying an Action Group, or SIEM-onboarded Log Analytics workspace IDs (siem_log_analytics_workspace_ids) on this test's Settings page. For DCRs hosted in another subscription, grant Microsoft.Insights/dataCollectionRules/read on that subscription or DCR.",
    versions: &[version(
        RULE,
        "Checks that running Windows and Linux VMs forward security logs to monitored Log Analytics workspaces. Reads running Windows and Linux Azure VMs and their network interfaces, public IPs, Load Balancers and Application Gateways to classify internet-facing (ISM-1906) and non-internet-facing (ISM-1907) servers, reads each VM's Azure Monitor Data Collection Rule associations and routed windowsEventLogs/syslog streams to Log Analytics workspaces (following cross-subscription DCRs when readable), and verifies either active workspace-scoped Scheduled Query Rules notifying an Action Group (required_scheduled_query_rules) or routing to declared Microsoft Sentinel / external SIEM Log Analytics workspaces (siem_log_analytics_workspace_ids). Records the settings and judged inputs for offline replay.",
        "Every running Windows and Linux VM routes its required security event logs (default Windows Security!* and Linux auth/authpriv/syslog, or operator-configured overrides) via a Data Collection Rule to a Log Analytics workspace covered by an enabled matching Scheduled Query Rule notifying an Action Group or listed in SIEM-onboarded Log Analytics workspaces, and every required Scheduled Query Rule pattern matches active notifying rules.",
        "Any running Windows or Linux VM lacks a Data Collection Rule association, omits a required Windows security XPath or Linux syslog facility, or routes security logs only to workspaces without an active matching alert rule or SIEM declaration; or a required Scheduled Query Rule pattern matches no rule or matches a rule with enabled = false, empty actionGroups, or empty scopes.",
        "Neither Required Scheduled Query Rule names or patterns (required_scheduled_query_rules) nor SIEM-onboarded Log Analytics workspace IDs (siem_log_analytics_workspace_ids) is set on this test's Settings page (or required Windows/Linux log channels are set to none while matching OS VMs run), an associated cross-subscription Data Collection Rule cannot be read (for example 403), a VM power state or OS type is unreported, a matching alert rule omits enabled, or any ARM listing failed with missing permission, expired credential, HTTP 429, or incomplete nextLink pagination.",
    )],
};

/// Validates a Windows Event Log XPath query (`<Channel>!<XPathFilter>`, e.g. `Security!*`).
pub(crate) fn valid_windows_xpath_query(value: &str) -> bool {
    if value.chars().any(char::is_control) {
        return false;
    }
    let Some((channel, filter)) = value.trim().split_once('!') else {
        return false;
    };
    !channel.trim().is_empty() && !filter.trim().is_empty()
}

/// Validates a Linux syslog facility name against Microsoft Learn's `SyslogDataSource` list.
pub(crate) fn valid_syslog_facility(value: &str) -> bool {
    let trimmed = value.trim();
    SYSLOG_FACILITIES
        .iter()
        .any(|facility| facility.eq_ignore_ascii_case(trimmed))
}

/// Validates a Scheduled Query Rule name or `*` wildcard pattern.
pub(crate) fn valid_scheduled_query_rule_pattern(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && !value.chars().any(char::is_control)
}

/// Validates an Azure Resource Manager Log Analytics workspace resource ID:
/// `/subscriptions/<guid>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<name>`.
pub(crate) fn valid_log_analytics_workspace_id(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.ends_with('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("/subscriptions/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 7
        && valid_guid(parts[0])
        && parts[1] == "resourcegroups"
        && !parts[2].is_empty()
        && parts[3] == "providers"
        && parts[4] == "microsoft.operationalinsights"
        && parts[5] == "workspaces"
        && !parts[6].is_empty()
}

pub const REQUIRED_WINDOWS_EVENT_XPATHS: Parameter = Parameter {
    key: "required_windows_event_xpaths",
    label: "Required Windows security event XPaths",
    description: "Windows Event Log XPath queries required on Windows server Data Collection Rules (defaults to Security!* when unset).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_windows_xpath_query,
    name_hint: "Windows Event Log XPath query (for example Security!*)",
    ignore_case: true,
};

pub const REQUIRED_LINUX_SYSLOG_FACILITIES: Parameter = Parameter {
    key: "required_linux_syslog_facilities",
    label: "Required Linux syslog facilities",
    description: "Syslog facility names required on Linux server Data Collection Rules (defaults to auth, authpriv, and syslog when unset).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_syslog_facility,
    name_hint: "Syslog facility name (for example auth, authpriv, syslog)",
    ignore_case: true,
};

pub const REQUIRED_SCHEDULED_QUERY_RULES: Parameter = Parameter {
    key: "required_scheduled_query_rules",
    label: "Required Scheduled Query Rule names or patterns",
    description: "Azure Monitor Scheduled Query Rule names or * wildcard patterns that must be enabled, scope the VMs' Log Analytics workspaces, and notify an Action Group. Configure this setting or SIEM-onboarded Log Analytics workspace IDs.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_scheduled_query_rule_pattern,
    name_hint: "Scheduled Query Rule name or wildcard pattern (for example sec-server-*)",
    ignore_case: true,
};

pub const SIEM_LOG_ANALYTICS_WORKSPACE_IDS: Parameter = Parameter {
    key: "siem_log_analytics_workspace_ids",
    label: "SIEM-onboarded Log Analytics workspace IDs",
    description: "ARM resource IDs of Log Analytics workspaces onboarded to Microsoft Sentinel or an external SIEM for automated security event analysis. Configure this setting or Required Scheduled Query Rule names or patterns.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_log_analytics_workspace_id,
    name_hint: "/subscriptions/<sub-id>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<name>",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: RULE.id,
    parameters: &[
        REQUIRED_WINDOWS_EVENT_XPATHS,
        REQUIRED_LINUX_SYSLOG_FACILITIES,
        REQUIRED_SCHEDULED_QUERY_RULES,
        SIEM_LOG_ANALYTICS_WORKSPACE_IDS,
    ],
};

pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[RuleParameterInput {
    rule_id: RULE.id,
    key: REQUIRED_LINUX_SYSLOG_FACILITIES.key,
    input: ParameterInput {
        control: Control::MultiChoice,
        bounds: None,
        options: SYSLOG_FACILITIES,
    },
}];

pub const JUDGE: Judge = Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge: judge_server_log_alerts,
};

// ---------------------------------------------------------------------------
// Recorded judged inputs and offline replay judge
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecordedVmOs {
    Windows,
    Linux,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecordedExposure {
    InternetFacing,
    NonInternetFacing,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedWorkspaceWindowsLogs {
    workspace_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    xpaths: Vec<String>,
}

impl RecordedWorkspaceWindowsLogs {
    fn consistent(&self) -> bool {
        self.workspace_id == self.workspace_id.trim()
            && is_non_empty_lowercase(&self.workspace_id)
            && !self.workspace_id.ends_with('/')
            && !self.xpaths.is_empty()
            && strictly_sorted_unique(&self.xpaths)
            && self.xpaths.iter().all(|xpath| is_canonical_xpath(xpath))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedWorkspaceSyslog {
    workspace_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    facilities: Vec<String>,
}

impl RecordedWorkspaceSyslog {
    fn consistent(&self) -> bool {
        self.workspace_id == self.workspace_id.trim()
            && is_non_empty_lowercase(&self.workspace_id)
            && !self.workspace_id.ends_with('/')
            && !self.facilities.is_empty()
            && strictly_sorted_unique(&self.facilities)
            && self
                .facilities
                .iter()
                .all(|fac| fac == fac.trim() && is_non_empty_lowercase(fac))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedVm {
    os: RecordedVmOs,
    exposure: RecordedExposure,
    has_dcr_associations: bool,
    has_association_gap: bool,
    has_unreadable_dcr: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    windows_logs: Vec<RecordedWorkspaceWindowsLogs>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    syslog: Vec<RecordedWorkspaceSyslog>,
}

impl RecordedVm {
    fn consistent(&self) -> bool {
        let windows_ws_unique = self
            .windows_logs
            .windows(2)
            .all(|pair| pair[0].workspace_id < pair[1].workspace_id);
        let syslog_ws_unique = self
            .syslog
            .windows(2)
            .all(|pair| pair[0].workspace_id < pair[1].workspace_id);
        let os_consistent = match self.os {
            RecordedVmOs::Windows => self.syslog.is_empty(),
            RecordedVmOs::Linux => self.windows_logs.is_empty(),
        };
        let assoc_consistent = self.has_dcr_associations
            || (!self.has_unreadable_dcr && self.windows_logs.is_empty() && self.syslog.is_empty());
        windows_ws_unique
            && syslog_ws_unique
            && os_consistent
            && assoc_consistent
            && self
                .windows_logs
                .iter()
                .all(RecordedWorkspaceWindowsLogs::consistent)
            && self.syslog.iter().all(RecordedWorkspaceSyslog::consistent)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedAlertPatternStatus {
    pattern: String,
    matched: bool,
    has_non_compliant_rule: bool,
    has_unknown_enabled_rule: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerLogAlertsInputs {
    has_source_gap: bool,
    has_dcr_list_gap: bool,
    has_alert_rules_gap: bool,
    has_unresolved_vm: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    running_vms: Vec<RecordedVm>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    alert_patterns: Vec<RecordedAlertPatternStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    active_covered_workspaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unknown_enabled_covered_workspaces: Vec<String>,
}

impl ServerLogAlertsInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        if !strictly_sorted_unique(&self.running_vms)
            || !self.running_vms.iter().all(RecordedVm::consistent)
        {
            return false;
        }
        if self.running_vms.is_empty() {
            return self.alert_patterns.is_empty()
                && self.active_covered_workspaces.is_empty()
                && self.unknown_enabled_covered_workspaces.is_empty()
                && !self.has_dcr_list_gap
                && !self.has_alert_rules_gap;
        }

        let expected_patterns: Vec<String> = ResolvedPolicy::from_settings(settings)
            .required_alert_rules
            .unwrap_or_default()
            .into_iter()
            .map(|pat| normalize(&pat))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if self.alert_patterns.len() != expected_patterns.len()
            || !self
                .alert_patterns
                .iter()
                .map(|p| p.pattern.as_str())
                .eq(expected_patterns.iter().map(String::as_str))
        {
            return false;
        }
        if !self.alert_patterns.iter().all(|p| {
            p.pattern == p.pattern.trim()
                && is_non_empty_lowercase(&p.pattern)
                && (p.matched || (!p.has_non_compliant_rule && !p.has_unknown_enabled_rule))
        }) {
            return false;
        }

        if self.alert_patterns.is_empty()
            && (!self.active_covered_workspaces.is_empty()
                || !self.unknown_enabled_covered_workspaces.is_empty())
        {
            return false;
        }
        if !self.alert_patterns.iter().any(|p| p.matched)
            && !self.active_covered_workspaces.is_empty()
        {
            return false;
        }
        if !self
            .alert_patterns
            .iter()
            .any(|p| p.has_unknown_enabled_rule)
            && !self.unknown_enabled_covered_workspaces.is_empty()
        {
            return false;
        }

        let vm_workspaces: HashSet<&str> = self
            .running_vms
            .iter()
            .flat_map(|vm| {
                vm.windows_logs
                    .iter()
                    .map(|ws| ws.workspace_id.as_str())
                    .chain(vm.syslog.iter().map(|ws| ws.workspace_id.as_str()))
            })
            .collect();
        strictly_sorted_unique(&self.active_covered_workspaces)
            && self
                .active_covered_workspaces
                .iter()
                .all(|ws| vm_workspaces.contains(ws.as_str()))
            && strictly_sorted_unique(&self.unknown_enabled_covered_workspaces)
            && self
                .unknown_enabled_covered_workspaces
                .iter()
                .all(|ws| vm_workspaces.contains(ws.as_str()))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ServerLogAlertsJudged {
    Unreadable,
    Evaluated(ServerLogAlertsInputs),
}

pub(super) fn unreadable_replay(settings: &Settings) -> (Settings, Value) {
    (
        settings.clone(),
        to_judged_value(&ServerLogAlertsJudged::Unreadable),
    )
}

fn judge_server_log_alerts(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(PARAMETERS.parameters) {
        return None;
    }
    let payload = serde_json::from_value::<ServerLogAlertsJudged>(judged.judged.clone()).ok()?;
    let inputs = match payload {
        ServerLogAlertsJudged::Unreadable => return Some(Outcome::InsufficientEvidence),
        ServerLogAlertsJudged::Evaluated(inputs) => inputs,
    };
    if !inputs.consistent(&judged.settings) {
        return None;
    }
    Some(decide(&inputs, &judged.settings))
}

// ---------------------------------------------------------------------------
// Pure normalization, matching and decision helpers
// ---------------------------------------------------------------------------

const LOG_ANALYTICS_WORKSPACE_TYPE: &str = "microsoft.operationalinsights/workspaces";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertRuleKind {
    LogAlert,
    LogToMetric,
    Other,
}

fn parse_alert_rule_kind(rule_item: &Value) -> AlertRuleKind {
    match rule_item.get("kind") {
        None | Some(Value::Null) => AlertRuleKind::LogAlert,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("LogAlert") {
                AlertRuleKind::LogAlert
            } else if trimmed.eq_ignore_ascii_case("LogToMetric") {
                AlertRuleKind::LogToMetric
            } else {
                AlertRuleKind::Other
            }
        }
        Some(_) => AlertRuleKind::Other,
    }
}

fn normalize_xpath(raw: &str) -> Option<(String, String)> {
    let (chan, filter) = raw.split_once('!')?;
    let chan = chan.trim().to_ascii_lowercase();
    let compact_filter: String = filter
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    (!chan.is_empty() && !compact_filter.is_empty()).then_some((chan, compact_filter))
}

fn canonical_xpath(raw: &str) -> Option<String> {
    let (chan, filter) = normalize_xpath(raw)?;
    Some(format!("{chan}!{filter}"))
}

fn is_canonical_xpath(value: &str) -> bool {
    canonical_xpath(value).as_deref() == Some(value)
}

/// Whether an observed DCR Windows Event Log XPath satisfies a required XPath.
/// A wildcard filter (`*`) on the same channel satisfies any required filter on that channel;
/// otherwise the whitespace-compacted filters must match case-insensitively.
fn xpath_satisfies(observed: &str, required: &str) -> bool {
    let (Some((obs_chan, obs_filter)), Some((req_chan, req_filter))) =
        (normalize_xpath(observed), normalize_xpath(required))
    else {
        return false;
    };
    obs_chan == req_chan && (obs_filter == "*" || obs_filter == req_filter)
}

/// Whether an observed DCR syslog facility list satisfies a required syslog facility.
fn syslog_satisfies(observed_facilities: &[String], required_facility: &str) -> bool {
    let req = normalize(required_facility);
    observed_facilities
        .iter()
        .any(|fac| fac == "*" || fac == &req)
}

/// Whether an Azure Monitor Scheduled Query Rule scope covers `workspace_id`.
/// Both arguments must be normalized lowercase ARM IDs without trailing slashes.
/// Explicit workspace scopes (`scope == workspace_id`) cover the workspace unless
/// `targetResourceTypes` explicitly restricts the rule to unrelated resource types;
/// subscription or resource-group prefix scopes require `targetResourceTypes` to include
/// `Microsoft.OperationalInsights/workspaces`.
fn scope_covers_workspace(
    scope: &str,
    target_resource_types_empty: bool,
    targets_log_analytics_workspaces: bool,
    workspace_id: &str,
) -> bool {
    if scope.is_empty() || workspace_id.is_empty() {
        return false;
    }
    if scope == workspace_id {
        return target_resource_types_empty || targets_log_analytics_workspaces;
    }
    targets_log_analytics_workspaces
        && workspace_id.starts_with(scope)
        && workspace_id.as_bytes().get(scope.len()) == Some(&b'/')
}

#[derive(Clone, Debug)]
struct ResolvedPolicy {
    /// Required Windows Event Log XPaths (`None` only when operator explicitly set `State::None`).
    windows_xpaths: Option<Vec<String>>,
    /// Required Linux syslog facilities (`None` only when operator explicitly set `State::None`).
    linux_facilities: Option<Vec<String>>,
    /// Required Scheduled Query Rule names/patterns (`None` when unset or `State::None`).
    required_alert_rules: Option<Vec<String>>,
    /// Declared SIEM-onboarded Log Analytics workspace IDs (`None` when unset or `State::None`).
    siem_workspaces: Option<Vec<String>>,
}

impl ResolvedPolicy {
    fn from_settings(settings: &Settings) -> Self {
        let windows_xpaths = match settings
            .get(REQUIRED_WINDOWS_EVENT_XPATHS.key)
            .map(|s| &s.state)
        {
            Some(State::None) => None,
            Some(State::Operator { .. }) => settings
                .names(REQUIRED_WINDOWS_EVENT_XPATHS.key)
                .filter(|v| !v.is_empty()),
            _ => Some(
                DEFAULT_WINDOWS_EVENT_XPATHS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
        };
        let linux_facilities = match settings
            .get(REQUIRED_LINUX_SYSLOG_FACILITIES.key)
            .map(|s| &s.state)
        {
            Some(State::None) => None,
            Some(State::Operator { .. }) => settings
                .names(REQUIRED_LINUX_SYSLOG_FACILITIES.key)
                .filter(|v| !v.is_empty()),
            _ => Some(
                DEFAULT_LINUX_SYSLOG_FACILITIES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            ),
        };
        let required_alert_rules = settings
            .names(REQUIRED_SCHEDULED_QUERY_RULES.key)
            .filter(|v| !v.is_empty());
        let siem_workspaces = settings
            .names(SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key)
            .filter(|v| !v.is_empty())
            .map(|ids| ids.into_iter().map(|id| normalize_arm_id(&id)).collect());
        Self {
            windows_xpaths,
            linux_facilities,
            required_alert_rules,
            siem_workspaces,
        }
    }

    fn alerting_configured(&self) -> bool {
        self.required_alert_rules.is_some() || self.siem_workspaces.is_some()
    }
}

fn decide(inputs: &ServerLogAlertsInputs, settings: &Settings) -> Outcome {
    if inputs.running_vms.is_empty() {
        return if inputs.has_source_gap || inputs.has_unresolved_vm {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        };
    }

    let policy = ResolvedPolicy::from_settings(settings);
    let mut failed = false;
    let mut undecided = inputs.has_source_gap
        || inputs.has_dcr_list_gap
        || inputs.has_alert_rules_gap
        || inputs.has_unresolved_vm;

    for pat in &inputs.alert_patterns {
        if !pat.matched {
            if inputs.has_alert_rules_gap {
                undecided = true;
            } else {
                failed = true;
            }
            continue;
        }
        if pat.has_non_compliant_rule {
            failed = true;
        }
        if pat.has_unknown_enabled_rule {
            undecided = true;
        }
    }

    let workspace_monitored = |ws_id: &str| -> bool {
        policy
            .siem_workspaces
            .as_ref()
            .is_some_and(|siem| siem.iter().any(|id| id == ws_id))
            || inputs
                .active_covered_workspaces
                .binary_search_by(|ws| ws.as_str().cmp(ws_id))
                .is_ok()
    };
    let workspace_maybe_monitored = |ws_id: &str| -> bool {
        inputs
            .unknown_enabled_covered_workspaces
            .binary_search_by(|ws| ws.as_str().cmp(ws_id))
            .is_ok()
    };

    let alerting_configured = policy.alerting_configured();
    if !alerting_configured {
        undecided = true;
    }

    for vm in &inputs.running_vms {
        let vm_gap = vm.has_association_gap || vm.has_unreadable_dcr || inputs.has_dcr_list_gap;
        if vm_gap {
            undecided = true;
        }
        if !vm.has_dcr_associations {
            if !vm.has_association_gap {
                failed = true;
            }
            continue;
        }
        match vm.os {
            RecordedVmOs::Windows => {
                let Some(required_xpaths) = &policy.windows_xpaths else {
                    undecided = true;
                    continue;
                };
                for req in required_xpaths {
                    let matching_workspaces: Vec<&str> = vm
                        .windows_logs
                        .iter()
                        .filter(|ws| ws.xpaths.iter().any(|obs| xpath_satisfies(obs, req)))
                        .map(|ws| ws.workspace_id.as_str())
                        .collect();
                    if matching_workspaces.is_empty() {
                        if vm_gap {
                            undecided = true;
                        } else {
                            failed = true;
                        }
                    } else if alerting_configured
                        && !matching_workspaces
                            .iter()
                            .any(|ws_id| workspace_monitored(ws_id))
                    {
                        if vm_gap
                            || (policy.required_alert_rules.is_some() && inputs.has_alert_rules_gap)
                            || matching_workspaces
                                .iter()
                                .any(|ws_id| workspace_maybe_monitored(ws_id))
                        {
                            undecided = true;
                        } else {
                            failed = true;
                        }
                    }
                }
            }
            RecordedVmOs::Linux => {
                let Some(required_facilities) = &policy.linux_facilities else {
                    undecided = true;
                    continue;
                };
                for req in required_facilities {
                    let matching_workspaces: Vec<&str> = vm
                        .syslog
                        .iter()
                        .filter(|ws| syslog_satisfies(&ws.facilities, req))
                        .map(|ws| ws.workspace_id.as_str())
                        .collect();
                    if matching_workspaces.is_empty() {
                        if vm_gap {
                            undecided = true;
                        } else {
                            failed = true;
                        }
                    } else if alerting_configured
                        && !matching_workspaces
                            .iter()
                            .any(|ws_id| workspace_monitored(ws_id))
                    {
                        if vm_gap
                            || (policy.required_alert_rules.is_some() && inputs.has_alert_rules_gap)
                            || matching_workspaces
                                .iter()
                                .any(|ws_id| workspace_maybe_monitored(ws_id))
                        {
                            undecided = true;
                        } else {
                            failed = true;
                        }
                    }
                }
            }
        }
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

// ---------------------------------------------------------------------------
// Snapshot extraction helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VmPowerState {
    Running,
    NotRunning,
    Unknown,
}

fn vm_power_state(view: &Value) -> VmPowerState {
    let Some(statuses) = view["statuses"].as_array() else {
        return VmPowerState::Unknown;
    };
    for status in statuses {
        let Some(code) = status["code"].as_str().map(str::trim) else {
            continue;
        };
        if code.eq_ignore_ascii_case("PowerState/running")
            || code.eq_ignore_ascii_case("PowerState/starting")
        {
            return VmPowerState::Running;
        }
        if code.eq_ignore_ascii_case("PowerState/deallocated")
            || code.eq_ignore_ascii_case("PowerState/deallocating")
            || code.eq_ignore_ascii_case("PowerState/stopped")
            || code.eq_ignore_ascii_case("PowerState/stopping")
        {
            return VmPowerState::NotRunning;
        }
    }
    VmPowerState::Unknown
}

fn vm_os_type(vm: &Value) -> Option<RecordedVmOs> {
    let props = properties(vm);
    if let Some(os_type) = props["storageProfile"]["osDisk"]["osType"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if os_type.eq_ignore_ascii_case("Windows") {
            return Some(RecordedVmOs::Windows);
        }
        if os_type.eq_ignore_ascii_case("Linux") {
            return Some(RecordedVmOs::Linux);
        }
        return None;
    }
    if is_windows_vm(vm) {
        return Some(RecordedVmOs::Windows);
    }
    if props["osProfile"]["linuxConfiguration"].is_object() {
        return Some(RecordedVmOs::Linux);
    }
    None
}

/// Maps each routed DCR stream name (lowercased) to the set of normalized Log Analytics workspace
/// ARM resource IDs that receive that stream via `dataFlows` -> `destinations.logAnalytics`.
fn dcr_stream_workspaces(dcr: &Value) -> HashMap<String, BTreeSet<String>> {
    let props = properties(dcr);
    let dest_to_ws: HashMap<String, String> = props["destinations"]["logAnalytics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|dest| {
            let name = dest["name"].as_str().map(normalize)?;
            let ws_id = dest["workspaceResourceId"].as_str().map(normalize_arm_id)?;
            (!name.is_empty() && !ws_id.is_empty() && !ws_id.ends_with('/'))
                .then_some((name, ws_id))
        })
        .collect();
    if dest_to_ws.is_empty() {
        return HashMap::new();
    }
    let mut stream_ws: HashMap<String, BTreeSet<String>> = HashMap::new();
    for flow in props["dataFlows"].as_array().into_iter().flatten() {
        let workspaces: Vec<&String> = flow["destinations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(normalize)
            .filter_map(|dest_name| dest_to_ws.get(&dest_name))
            .collect();
        if workspaces.is_empty() {
            continue;
        }
        for stream in flow["streams"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(normalize)
            .filter(|s| !s.is_empty())
        {
            let entry = stream_ws.entry(stream).or_default();
            for ws in &workspaces {
                entry.insert((*ws).clone());
            }
        }
    }
    stream_ws
}

#[derive(Default)]
struct VmDcrLogs {
    routed_windows_streams: BTreeSet<String>,
    routed_syslog_streams: BTreeSet<String>,
    windows_by_ws: BTreeMap<String, BTreeSet<String>>,
    syslog_by_ws: BTreeMap<String, BTreeSet<String>>,
}

fn extract_dcr_logs(dcr: &Value, os: RecordedVmOs, out: &mut VmDcrLogs) {
    let stream_ws = dcr_stream_workspaces(dcr);
    if stream_ws.is_empty() {
        return;
    }
    let sources = &properties(dcr)["dataSources"];
    match os {
        RecordedVmOs::Windows => {
            for source in sources["windowsEventLogs"].as_array().into_iter().flatten() {
                let mut target_workspaces = BTreeSet::new();
                for stream in source["streams"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(normalize)
                {
                    if let Some(workspaces) = stream_ws.get(&stream) {
                        out.routed_windows_streams.insert(stream);
                        target_workspaces.extend(workspaces.iter().cloned());
                    }
                }
                if target_workspaces.is_empty() {
                    continue;
                }
                let xpaths: Vec<String> = source["xPathQueries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter_map(canonical_xpath)
                    .collect();
                if xpaths.is_empty() {
                    continue;
                }
                for ws in target_workspaces {
                    out.windows_by_ws
                        .entry(ws)
                        .or_default()
                        .extend(xpaths.iter().cloned());
                }
            }
        }
        RecordedVmOs::Linux => {
            for source in sources["syslog"].as_array().into_iter().flatten() {
                // If logLevels is explicitly present and empty, no syslog records are collected.
                let levels_active = source["logLevels"].as_array().is_none_or(|levels| {
                    levels
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|level| !level.trim().is_empty())
                });
                if !levels_active {
                    continue;
                }
                let mut target_workspaces = BTreeSet::new();
                for stream in source["streams"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(normalize)
                {
                    if let Some(workspaces) = stream_ws.get(&stream) {
                        out.routed_syslog_streams.insert(stream);
                        target_workspaces.extend(workspaces.iter().cloned());
                    }
                }
                if target_workspaces.is_empty() {
                    continue;
                }
                let facilities: Vec<String> = source["facilityNames"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(normalize)
                    .filter(|f| !f.is_empty())
                    .collect();
                if facilities.is_empty() {
                    continue;
                }
                for ws in target_workspaces {
                    out.syslog_by_ws
                        .entry(ws)
                        .or_default()
                        .extend(facilities.iter().cloned());
                }
            }
        }
    }
}

fn unique_key(seen: &mut HashSet<String>, base: String, index: usize) -> String {
    if seen.insert(base.clone()) {
        base
    } else {
        let fallback = format!("{base}-{index}");
        seen.insert(fallback.clone());
        fallback
    }
}

fn join_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlertRuleEnabled {
    True,
    False,
    Unknown,
}

struct ParsedAlertRule {
    display_label: String,
    obs_key: String,
    names: Vec<String>,
    enabled: AlertRuleEnabled,
    has_action_groups: bool,
    scopes: Vec<String>,
    target_resource_types: Vec<String>,
    target_resource_types_empty: bool,
    targets_log_analytics_workspaces: bool,
    evaluation_frequency: String,
    window_size: String,
    action_groups: Vec<String>,
}

impl ParsedAlertRule {
    fn is_non_compliant(&self) -> bool {
        self.enabled == AlertRuleEnabled::False || !self.has_action_groups || self.scopes.is_empty()
    }

    fn is_unknown_enabled(&self) -> bool {
        !self.is_non_compliant() && self.enabled == AlertRuleEnabled::Unknown
    }

    fn covers_workspace(&self, workspace_id: &str) -> bool {
        self.scopes.iter().any(|scope| {
            scope_covers_workspace(
                scope,
                self.target_resource_types_empty,
                self.targets_log_analytics_workspaces,
                workspace_id,
            )
        })
    }
}

#[derive(Default)]
struct ExposureCounts {
    windows: usize,
    linux: usize,
    compliant: usize,
    non_compliant: usize,
    unverified: usize,
}

impl ExposureCounts {
    fn total(&self) -> Option<usize> {
        self.windows.checked_add(self.linux)
    }
}

// ---------------------------------------------------------------------------
// Live rule evaluation
// ---------------------------------------------------------------------------

pub(super) fn evaluate(
    snapshot: &Snapshot,
    settings: &Settings,
    as_of: DateTime<Utc>,
) -> Evaluation {
    let mut eval = Evaluation::new();
    eval.settings = Some(settings.clone());
    let read_time = as_of.to_rfc3339();

    let vms = &snapshot.virtual_machines.vms;
    eval.gap(vms, "virtual machines");
    let mut has_source_gap = vms.gap.is_some();
    let mut has_unresolved_vm = false;

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut running_vm_indices: Vec<(usize, &Value, RecordedVmOs)> = Vec::new();
    let mut undecided_facts: Vec<(String, String, String)> = Vec::new();
    let mut passing_facts: Vec<(String, String, String)> = Vec::new();
    let mut failing_facts: Vec<(String, String, String)> = Vec::new();

    for (index, vm) in vms.items.iter().enumerate() {
        let vm_name = resource_name(vm);
        let vm_id = vm["id"].as_str().map(str::trim).unwrap_or(&vm_name);
        let vm_key = resource_key(vm, index);
        match snapshot.virtual_machines.instance_views.get(index) {
            Some(Ok(view)) => match vm_power_state(view) {
                VmPowerState::NotRunning => {
                    let key = unique_key(&mut seen_keys, format!("vm-stopped-{vm_key}"), index);
                    passing_facts.push((
                        key,
                        "Stopped VM skipped".to_owned(),
                        format!("{vm_name} ({vm_id}): VM is stopped or deallocated; skipped."),
                    ));
                }
                VmPowerState::Unknown => {
                    has_unresolved_vm = true;
                    eval.undecided();
                    let key = unique_key(&mut seen_keys, format!("vm-{vm_key}"), index);
                    undecided_facts.push((
                        key,
                        "Unverified VM power state".to_owned(),
                        format!(
                            "{vm_name} ({vm_id}): VM power state was not reported by instanceView."
                        ),
                    ));
                }
                VmPowerState::Running => match vm_os_type(vm) {
                    Some(os) => running_vm_indices.push((index, vm, os)),
                    None => {
                        has_unresolved_vm = true;
                        eval.undecided();
                        let key = unique_key(&mut seen_keys, format!("vm-{vm_key}"), index);
                        undecided_facts.push((
                            key,
                            "Unverified VM OS type".to_owned(),
                            format!(
                                "{vm_name} ({vm_id}): running VM did not report Windows or Linux OS type."
                            ),
                        ));
                    }
                },
            },
            Some(Err(err)) => {
                has_unresolved_vm = true;
                let what = if seen_keys.insert(format!("gap-instanceView of {vm_key}")) {
                    format!("instanceView of {vm_key}")
                } else {
                    let fallback = format!("instanceView of {vm_key}-{index}");
                    seen_keys.insert(format!("gap-{fallback}"));
                    fallback
                };
                eval.single_gap(*err, &what);
                eval.undecided();
            }
            None => {
                has_unresolved_vm = true;
                eval.undecided();
                let key = unique_key(&mut seen_keys, format!("vm-{vm_key}"), index);
                undecided_facts.push((
                    key,
                    "Unverified VM power state".to_owned(),
                    format!("{vm_name} ({vm_id}): VM instanceView was not collected."),
                ));
            }
        }
    }

    if running_vm_indices.is_empty() {
        if !has_source_gap && !has_unresolved_vm {
            eval.outcome = Outcome::NotApplicable;
            let detail = if vms.items.is_empty() {
                "The subscription has no virtual machines.".to_owned()
            } else {
                "The subscription has no running virtual machines.".to_owned()
            };
            eval.fact("none-running-vms".to_owned(), "Nothing to check", detail);
        } else {
            eval.undecided();
        }
        eval.trimmable.extend(undecided_facts);
        eval.trimmable.extend(passing_facts);
        eval.judged = Some(to_judged_value(&ServerLogAlertsJudged::Evaluated(
            ServerLogAlertsInputs {
                has_source_gap,
                has_dcr_list_gap: false,
                has_alert_rules_gap: false,
                has_unresolved_vm,
                running_vms: Vec::new(),
                alert_patterns: Vec::new(),
                active_covered_workspaces: Vec::new(),
                unknown_enabled_covered_workspaces: Vec::new(),
            },
        )));
        return eval;
    }

    // Network exposure sources, DCR listing, and Scheduled Query Rules listing
    eval.gap(&snapshot.network_interfaces, "network interfaces");
    eval.gap(&snapshot.public_ip_addresses, "public IP addresses");
    eval.gap(&snapshot.load_balancers, "load balancers");
    eval.gap(&snapshot.application_gateways, "application gateways");
    eval.gap(&snapshot.data_collection_rules, "Data Collection Rules");
    eval.gap(&snapshot.scheduled_query_rules, "Scheduled Query Rules");

    has_source_gap |= snapshot.network_interfaces.gap.is_some()
        || snapshot.public_ip_addresses.gap.is_some()
        || snapshot.load_balancers.gap.is_some()
        || snapshot.application_gateways.gap.is_some();
    let has_dcr_list_gap = snapshot.data_collection_rules.gap.is_some();
    let mut has_alert_rules_gap = snapshot.scheduled_query_rules.gap.is_some();

    let policy = ResolvedPolicy::from_settings(settings);

    // Parse subscription Scheduled Query Rules (never reading or storing KQL query bodies).
    // Only LogAlert rules (omitted/null or "LogAlert" kind) are alerting rules; LogToMetric and
    // unrecognized kinds are excluded as non-alerting.
    let mut parsed_rules: Vec<ParsedAlertRule> = Vec::new();
    for (r_idx, rule_item) in snapshot.scheduled_query_rules.items.iter().enumerate() {
        match parse_alert_rule_kind(rule_item) {
            AlertRuleKind::LogAlert => {}
            AlertRuleKind::LogToMetric | AlertRuleKind::Other => continue,
        }
        let props = properties(rule_item);
        let raw_name = rule_item["name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_display = props["displayName"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut names_set = BTreeSet::new();
        if let Some(n) = raw_name {
            names_set.insert(normalize(n));
        }
        if let Some(d) = raw_display {
            names_set.insert(normalize(d));
        }
        let rule_key = unique_key(
            &mut seen_keys,
            format!("alert-rule-{}", resource_key(rule_item, r_idx)),
            r_idx,
        );
        if names_set.is_empty() {
            has_alert_rules_gap = true;
            eval.undecided();
            undecided_facts.push((
                rule_key,
                "Unverified Scheduled Query Rule".to_owned(),
                format!("Scheduled Query Rule at index {r_idx} reported no name or displayName; readAt={read_time}."),
            ));
            continue;
        }
        let display_label = match (raw_name, raw_display) {
            (Some(n), Some(d)) if !n.eq_ignore_ascii_case(d) => format!("{n} ({d})"),
            (Some(n), _) => n.to_owned(),
            (None, Some(d)) => d.to_owned(),
            (None, None) => unreachable!(),
        };
        let enabled = match props["enabled"].as_bool() {
            Some(true) => AlertRuleEnabled::True,
            Some(false) => AlertRuleEnabled::False,
            None => AlertRuleEnabled::Unknown,
        };
        let scopes: Vec<String> = props["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(normalize_arm_id)
            .filter(|s| !s.is_empty() && !s.ends_with('/'))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let target_resource_types: Vec<String> = props["targetResourceTypes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(normalize)
            .filter(|t| !t.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let target_resource_types_empty = target_resource_types.is_empty();
        let targets_log_analytics_workspaces = target_resource_types
            .iter()
            .any(|t| t == LOG_ANALYTICS_WORKSPACE_TYPE);
        let action_groups: Vec<String> = props["actions"]["actionGroups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let evaluation_frequency = props["evaluationFrequency"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("not reported")
            .to_owned();
        let window_size = props["windowSize"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("not reported")
            .to_owned();

        parsed_rules.push(ParsedAlertRule {
            display_label,
            obs_key: rule_key,
            names: names_set.into_iter().collect(),
            enabled,
            has_action_groups: !action_groups.is_empty(),
            scopes,
            target_resource_types,
            target_resource_types_empty,
            targets_log_analytics_workspaces,
            evaluation_frequency,
            window_size,
            action_groups,
        });
    }

    // Evaluate Scheduled Query Rules against required_scheduled_query_rules patterns
    let mut alert_patterns: Vec<RecordedAlertPatternStatus> = Vec::new();
    let mut matched_rule_indices: HashSet<usize> = HashSet::new();
    if let Some(patterns) = &policy.required_alert_rules {
        let normalized_patterns: Vec<String> = patterns
            .iter()
            .map(|pat| normalize(pat))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for (p_idx, pat) in normalized_patterns.into_iter().enumerate() {
            let matching: Vec<usize> = parsed_rules
                .iter()
                .enumerate()
                .filter(|(_, pr)| pr.names.iter().any(|name| action_matches(&pat, name)))
                .map(|(idx, _)| idx)
                .collect();
            if matching.is_empty() {
                let key = unique_key(&mut seen_keys, format!("missing-alert-rule-{p_idx}"), p_idx);
                if has_alert_rules_gap {
                    eval.undecided();
                    undecided_facts.push((
                        key,
                        "Unverified required Scheduled Query Rule".to_owned(),
                        format!(
                            "Required Scheduled Query Rule pattern '{pat}' could not be verified because Scheduled Query Rules were not read in full; readAt={read_time}."
                        ),
                    ));
                } else {
                    eval.fail();
                    failing_facts.push((
                        key,
                        "Missing required Scheduled Query Rule".to_owned(),
                        format!(
                            "No subscription Scheduled Query Rule matches required pattern '{pat}'; readAt={read_time}."
                        ),
                    ));
                }
                alert_patterns.push(RecordedAlertPatternStatus {
                    pattern: pat,
                    matched: false,
                    has_non_compliant_rule: false,
                    has_unknown_enabled_rule: false,
                });
                continue;
            }
            let mut has_non_compliant_rule = false;
            let mut has_unknown_enabled_rule = false;
            for idx in matching {
                matched_rule_indices.insert(idx);
                let pr = &parsed_rules[idx];
                if pr.is_non_compliant() {
                    has_non_compliant_rule = true;
                } else if pr.is_unknown_enabled() {
                    has_unknown_enabled_rule = true;
                }
            }
            alert_patterns.push(RecordedAlertPatternStatus {
                pattern: pat,
                matched: true,
                has_non_compliant_rule,
                has_unknown_enabled_rule,
            });
        }
    }

    let mut active_matching_rules: Vec<usize> = Vec::new();
    let mut unknown_enabled_matching_rules: Vec<usize> = Vec::new();
    let mut observed_rule_facts: Vec<(String, String, String)> = Vec::new();
    for (idx, pr) in parsed_rules.iter().enumerate() {
        let enabled_str = match pr.enabled {
            AlertRuleEnabled::True => "true",
            AlertRuleEnabled::False => "false",
            AlertRuleEnabled::Unknown => "not reported",
        };
        let is_required_match = matched_rule_indices.contains(&idx);
        let target_types_part = if pr.target_resource_types.is_empty() {
            String::new()
        } else {
            format!(
                ", targetResourceTypes=[{}]",
                pr.target_resource_types.join(", ")
            )
        };
        let base_evidence = format!(
            "{}: enabled={enabled_str}, scopes=[{}]{target_types_part}, evaluationFrequency={}, windowSize={}, actionGroups=[{}], readAt={read_time}",
            pr.display_label,
            join_or_none(&pr.scopes),
            pr.evaluation_frequency,
            pr.window_size,
            join_or_none(&pr.action_groups),
        );
        if is_required_match {
            let mut problems: Vec<&str> = Vec::new();
            if pr.enabled == AlertRuleEnabled::False {
                problems.push("enabled is false");
            }
            if !pr.has_action_groups {
                problems.push("actions.actionGroups is empty");
            }
            if pr.scopes.is_empty() {
                problems.push("scopes is empty");
            }
            if !problems.is_empty() {
                eval.fail();
                failing_facts.push((
                    pr.obs_key.clone(),
                    "Inactive or unrouted Scheduled Query Rule".to_owned(),
                    format!(
                        "{base_evidence}; required alert rule failed ({}).",
                        problems.join(", ")
                    ),
                ));
            } else if pr.is_unknown_enabled() {
                eval.undecided();
                unknown_enabled_matching_rules.push(idx);
                undecided_facts.push((
                    pr.obs_key.clone(),
                    "Unverified Scheduled Query Rule".to_owned(),
                    format!("{base_evidence}; enabled state was not reported."),
                ));
            } else {
                active_matching_rules.push(idx);
                passing_facts.push((
                    pr.obs_key.clone(),
                    "Scheduled Query Rule".to_owned(),
                    format!("{base_evidence}; active required alert rule notifying Action Group."),
                ));
            }
        } else {
            observed_rule_facts.push((
                pr.obs_key.clone(),
                "Scheduled Query Rule".to_owned(),
                format!("{base_evidence}; observed subscription rule."),
            ));
        }
    }

    let workspace_covered_by_active = |ws_id: &str| -> bool {
        active_matching_rules
            .iter()
            .any(|&idx| parsed_rules[idx].covers_workspace(ws_id))
    };
    let workspace_monitored = |ws_id: &str| -> bool {
        policy
            .siem_workspaces
            .as_ref()
            .is_some_and(|siem| siem.iter().any(|id| id == ws_id))
            || workspace_covered_by_active(ws_id)
    };
    let workspace_maybe_monitored = |ws_id: &str| -> bool {
        unknown_enabled_matching_rules
            .iter()
            .any(|&idx| parsed_rules[idx].covers_workspace(ws_id))
    };

    // Index local DCRs by normalized ARM ID
    let dcr_by_id: HashMap<String, &Value> = snapshot
        .data_collection_rules
        .items
        .iter()
        .filter_map(|dcr| dcr["id"].as_str().map(|id| (normalize_arm_id(id), dcr)))
        .collect();
    let internet_vms = internet_facing_vm_ids(snapshot);
    let mut gapped_remote_dcrs: HashSet<String> = HashSet::new();
    let mut recorded_vms_set: BTreeSet<RecordedVm> = BTreeSet::new();

    let mut inet_counts = ExposureCounts::default();
    let mut int_counts = ExposureCounts::default();
    let mut saw_windows_vm = false;
    let mut saw_linux_vm = false;
    let alerting_configured = policy.alerting_configured();

    for (vm_idx, vm, os) in running_vm_indices {
        let vm_name = resource_name(vm);
        let vm_id_raw = vm["id"].as_str().map(str::trim).unwrap_or(&vm_name);
        let vm_id_norm = normalize(vm_id_raw);
        let vm_key = resource_key(vm, vm_idx);
        let obs_key = unique_key(&mut seen_keys, format!("vm-{vm_key}"), vm_idx);

        let internet_facing = internet_vms.contains(&vm_id_norm);
        let exposure = if internet_facing {
            RecordedExposure::InternetFacing
        } else {
            RecordedExposure::NonInternetFacing
        };
        let exposure_label = if internet_facing {
            "internet-facing"
        } else {
            "non-internet-facing"
        };
        let os_label = match os {
            RecordedVmOs::Windows => {
                saw_windows_vm = true;
                "Windows"
            }
            RecordedVmOs::Linux => {
                saw_linux_vm = true;
                "Linux"
            }
        };
        let counts = if internet_facing {
            &mut inet_counts
        } else {
            &mut int_counts
        };
        let inc_ok = match os {
            RecordedVmOs::Windows => checked_inc(&mut counts.windows),
            RecordedVmOs::Linux => checked_inc(&mut counts.linux),
        };
        if !inc_ok {
            has_source_gap = true;
            eval.undecided();
        }

        let Some(associations) = snapshot.virtual_machines.dcr_associations.get(vm_idx) else {
            has_unresolved_vm = true;
            eval.undecided();
            if !checked_inc(&mut counts.unverified) {
                has_source_gap = true;
            }
            recorded_vms_set.insert(RecordedVm {
                os,
                exposure,
                has_dcr_associations: false,
                has_association_gap: true,
                has_unreadable_dcr: false,
                windows_logs: Vec::new(),
                syslog: Vec::new(),
            });
            undecided_facts.push((
                obs_key,
                "Unverified server logging".to_owned(),
                format!(
                    "{vm_name} ({vm_id_raw}): OS={os_label}, exposure={exposure_label}, DCRs=[unknown]; Data Collection Rule associations were not collected."
                ),
            ));
            continue;
        };
        let assoc_what =
            if seen_keys.insert(format!("gap-Data Collection Rule associations of {vm_key}")) {
                format!("Data Collection Rule associations of {vm_key}")
            } else {
                let fallback = format!("Data Collection Rule associations of {vm_key}-{vm_idx}");
                seen_keys.insert(format!("gap-{fallback}"));
                fallback
            };
        eval.gap(associations, &assoc_what);
        let has_association_gap = associations.gap.is_some();

        let mut assoc_dcr_ids: Vec<String> = Vec::new();
        let mut seen_assoc_dcrs: HashSet<String> = HashSet::new();
        for assoc in &associations.items {
            if let Some(raw_dcr_id) = properties(assoc)["dataCollectionRuleId"]
                .as_str()
                .map(str::trim)
                .filter(|id| !id.is_empty())
            {
                let norm = normalize_arm_id(raw_dcr_id);
                if seen_assoc_dcrs.insert(norm) {
                    assoc_dcr_ids.push(raw_dcr_id.to_owned());
                }
            }
        }

        let has_dcr_associations = !assoc_dcr_ids.is_empty();
        let mut logs = VmDcrLogs::default();
        let mut unreadable_dcrs: Vec<String> = Vec::new();
        for raw_dcr_id in &assoc_dcr_ids {
            let dcr_norm = normalize_arm_id(raw_dcr_id);
            if let Some(dcr) = dcr_by_id.get(&dcr_norm) {
                extract_dcr_logs(dcr, os, &mut logs);
            } else {
                match snapshot.referenced_dcrs.get(&dcr_norm) {
                    Some(Ok(dcr)) => extract_dcr_logs(dcr, os, &mut logs),
                    Some(Err(err)) => {
                        if gapped_remote_dcrs.insert(dcr_norm.clone()) {
                            eval.partial_gap(
                                *err,
                                true,
                                format!("gap-Data Collection Rule {dcr_norm}"),
                                format!(
                                    "The Data Collection Rule {dcr_norm} could not be read: {}.",
                                    err.describe()
                                ),
                            );
                        }
                        unreadable_dcrs.push(raw_dcr_id.clone());
                    }
                    None => {
                        if gapped_remote_dcrs.insert(dcr_norm.clone()) {
                            let err = crate::azure::source::SourceError::Unavailable;
                            eval.partial_gap(
                                err,
                                true,
                                format!("gap-Data Collection Rule {dcr_norm}"),
                                format!(
                                    "The Data Collection Rule {dcr_norm} could not be read: {}.",
                                    err.describe()
                                ),
                            );
                        }
                        unreadable_dcrs.push(raw_dcr_id.clone());
                    }
                }
            }
        }
        let has_unreadable_dcr = !unreadable_dcrs.is_empty();
        let vm_gap = has_association_gap || has_unreadable_dcr || has_dcr_list_gap;

        let windows_logs: Vec<RecordedWorkspaceWindowsLogs> = logs
            .windows_by_ws
            .iter()
            .filter(|(_, xpaths)| !xpaths.is_empty())
            .map(|(ws_id, xpaths)| RecordedWorkspaceWindowsLogs {
                workspace_id: ws_id.clone(),
                xpaths: xpaths.iter().cloned().collect(),
            })
            .collect();
        let syslog: Vec<RecordedWorkspaceSyslog> = logs
            .syslog_by_ws
            .iter()
            .filter(|(_, facs)| !facs.is_empty())
            .map(|(ws_id, facs)| RecordedWorkspaceSyslog {
                workspace_id: ws_id.clone(),
                facilities: facs.iter().cloned().collect(),
            })
            .collect();

        let (stream_kind, routed_streams, target_workspaces): (&str, Vec<String>, Vec<String>) =
            match os {
                RecordedVmOs::Windows => (
                    "windowsEventLogs",
                    logs.routed_windows_streams.iter().cloned().collect(),
                    windows_logs
                        .iter()
                        .map(|w| w.workspace_id.clone())
                        .collect(),
                ),
                RecordedVmOs::Linux => (
                    "syslog",
                    logs.routed_syslog_streams.iter().cloned().collect(),
                    syslog.iter().map(|s| s.workspace_id.clone()).collect(),
                ),
            };

        recorded_vms_set.insert(RecordedVm {
            os,
            exposure,
            has_dcr_associations,
            has_association_gap,
            has_unreadable_dcr,
            windows_logs: windows_logs.clone(),
            syslog: syslog.clone(),
        });

        let vm_prefix = format!(
            "{vm_name} ({vm_id_raw}): OS={os_label}, exposure={exposure_label}, DCRs=[{}], routed {stream_kind} streams=[{}], Log Analytics workspaces=[{}]",
            join_or_none(&assoc_dcr_ids),
            join_or_none(&routed_streams),
            join_or_none(&target_workspaces),
        );

        if !has_dcr_associations {
            if has_association_gap {
                eval.undecided();
                if !checked_inc(&mut counts.unverified) {
                    has_source_gap = true;
                }
                undecided_facts.push((
                    obs_key,
                    "Unverified server logging".to_owned(),
                    format!(
                        "{vm_prefix}; Data Collection Rule associations could not be read in full."
                    ),
                ));
            } else {
                eval.fail();
                if !checked_inc(&mut counts.non_compliant) {
                    has_source_gap = true;
                }
                failing_facts.push((
                    obs_key,
                    "Non-compliant server logging".to_owned(),
                    format!(
                        "{vm_prefix}; no Azure Monitor Data Collection Rule associated for {os_label} security logging."
                    ),
                ));
            }
            continue;
        }

        let (
            missing_requirements,
            unmonitored_requirements,
            maybe_monitored_requirements,
            setting_blocked,
        ): (Vec<String>, Vec<String>, Vec<String>, bool) = match os {
            RecordedVmOs::Windows => match &policy.windows_xpaths {
                None => (Vec::new(), Vec::new(), Vec::new(), true),
                Some(reqs) => {
                    let mut missing = Vec::new();
                    let mut unmonitored = Vec::new();
                    let mut maybe_monitored = Vec::new();
                    for req in reqs {
                        let ws_matches: Vec<&str> = windows_logs
                            .iter()
                            .filter(|ws| ws.xpaths.iter().any(|obs| xpath_satisfies(obs, req)))
                            .map(|ws| ws.workspace_id.as_str())
                            .collect();
                        if ws_matches.is_empty() {
                            missing.push(req.clone());
                        } else if alerting_configured
                            && !ws_matches.iter().any(|ws_id| workspace_monitored(ws_id))
                        {
                            if ws_matches
                                .iter()
                                .any(|ws_id| workspace_maybe_monitored(ws_id))
                            {
                                maybe_monitored.push(req.clone());
                            } else {
                                unmonitored.push(req.clone());
                            }
                        }
                    }
                    (missing, unmonitored, maybe_monitored, false)
                }
            },
            RecordedVmOs::Linux => match &policy.linux_facilities {
                None => (Vec::new(), Vec::new(), Vec::new(), true),
                Some(reqs) => {
                    let mut missing = Vec::new();
                    let mut unmonitored = Vec::new();
                    let mut maybe_monitored = Vec::new();
                    for req in reqs {
                        let ws_matches: Vec<&str> = syslog
                            .iter()
                            .filter(|ws| syslog_satisfies(&ws.facilities, req))
                            .map(|ws| ws.workspace_id.as_str())
                            .collect();
                        if ws_matches.is_empty() {
                            missing.push(req.clone());
                        } else if alerting_configured
                            && !ws_matches.iter().any(|ws_id| workspace_monitored(ws_id))
                        {
                            if ws_matches
                                .iter()
                                .any(|ws_id| workspace_maybe_monitored(ws_id))
                            {
                                maybe_monitored.push(req.clone());
                            } else {
                                unmonitored.push(req.clone());
                            }
                        }
                    }
                    (missing, unmonitored, maybe_monitored, false)
                }
            },
        };

        if setting_blocked {
            eval.undecided();
            if !checked_inc(&mut counts.unverified) {
                has_source_gap = true;
            }
            undecided_facts.push((
                obs_key,
                "Unverified server logging".to_owned(),
                format!("{vm_prefix}; required {os_label} log collection setting is set to none."),
            ));
        } else if !missing_requirements.is_empty() {
            if vm_gap {
                eval.undecided();
                if !checked_inc(&mut counts.unverified) {
                    has_source_gap = true;
                }
                let reason = if !unreadable_dcrs.is_empty() {
                    format!(
                        "associated Data Collection Rule(s) could not be read ({})",
                        unreadable_dcrs.join(", ")
                    )
                } else {
                    "Data Collection Rules or associations could not be read in full".to_owned()
                };
                undecided_facts.push((
                    obs_key,
                    "Unverified server logging".to_owned(),
                    format!(
                        "{vm_prefix}; missing required {os_label} logging ({}) could not be confirmed because {reason}.",
                        missing_requirements.join(", ")
                    ),
                ));
            } else {
                eval.fail();
                if !checked_inc(&mut counts.non_compliant) {
                    has_source_gap = true;
                }
                failing_facts.push((
                    obs_key,
                    "Non-compliant server logging".to_owned(),
                    format!(
                        "{vm_prefix}; associated DCRs do not route required {os_label} logging ({}) to Log Analytics.",
                        missing_requirements.join(", ")
                    ),
                ));
            }
        } else if !unmonitored_requirements.is_empty() {
            if vm_gap || (policy.required_alert_rules.is_some() && has_alert_rules_gap) {
                eval.undecided();
                if !checked_inc(&mut counts.unverified) {
                    has_source_gap = true;
                }
                undecided_facts.push((
                    obs_key,
                    "Unverified server logging".to_owned(),
                    format!(
                        "{vm_prefix}; alerting coverage for ({}) could not be verified because DCR or Scheduled Query Rule listings were incomplete.",
                        unmonitored_requirements.join(", ")
                    ),
                ));
            } else {
                eval.fail();
                if !checked_inc(&mut counts.non_compliant) {
                    has_source_gap = true;
                }
                failing_facts.push((
                    obs_key,
                    "Non-compliant server logging".to_owned(),
                    format!(
                        "{vm_prefix}; target Log Analytics workspace(s) receiving ({}) are neither covered by an active matching Scheduled Query Rule nor listed in SIEM-onboarded Log Analytics workspace IDs.",
                        unmonitored_requirements.join(", ")
                    ),
                ));
            }
        } else if !maybe_monitored_requirements.is_empty() {
            eval.undecided();
            if !checked_inc(&mut counts.unverified) {
                has_source_gap = true;
            }
            undecided_facts.push((
                obs_key,
                "Unverified server logging".to_owned(),
                format!(
                    "{vm_prefix}; alerting coverage for ({}) could not be verified because a matching Scheduled Query Rule did not report its enabled state.",
                    maybe_monitored_requirements.join(", ")
                ),
            ));
        } else if vm_gap {
            eval.undecided();
            if !checked_inc(&mut counts.unverified) {
                has_source_gap = true;
            }
            let reason = if !unreadable_dcrs.is_empty() {
                format!(
                    "associated Data Collection Rule(s) could not be read ({})",
                    unreadable_dcrs.join(", ")
                )
            } else {
                "Data Collection Rules or associations could not be read in full".to_owned()
            };
            undecided_facts.push((
                obs_key,
                "Unverified server logging".to_owned(),
                format!("{vm_prefix}; {reason}."),
            ));
        } else if !alerting_configured {
            eval.undecided();
            if !checked_inc(&mut counts.unverified) {
                has_source_gap = true;
            }
            undecided_facts.push((
                obs_key,
                "Unverified server logging".to_owned(),
                format!(
                    "{vm_prefix}; required {os_label} logs route to Log Analytics, but neither Scheduled Query Rules nor SIEM workspaces are configured."
                ),
            ));
        } else {
            if !checked_inc(&mut counts.compliant) {
                has_source_gap = true;
            }
            passing_facts.push((
                obs_key,
                "Server logging".to_owned(),
                format!(
                    "{vm_prefix}; required {os_label} security logs routed to monitored Log Analytics workspace."
                ),
            ));
        }
    }

    if has_source_gap || has_dcr_list_gap || has_alert_rules_gap || has_unresolved_vm {
        eval.undecided();
    }

    // Record SettingNotSet blocking settings ONLY when the check did not already fail
    // (portable::Bundle::replay_judged forbids CoverageReason::SettingNotSet with Outcome::Failed).
    if saw_windows_vm && policy.windows_xpaths.is_none() {
        if eval.outcome != Outcome::Failed {
            eval.missing_setting_or_none(&REQUIRED_WINDOWS_EVENT_XPATHS, true);
        } else {
            eval.fact(
                format!("setting-note-{}", REQUIRED_WINDOWS_EVENT_XPATHS.key),
                "Setting note",
                format!(
                    "{} ({}) is set to none on this test's Settings page.",
                    REQUIRED_WINDOWS_EVENT_XPATHS.label, REQUIRED_WINDOWS_EVENT_XPATHS.key
                ),
            );
        }
    }
    if saw_linux_vm && policy.linux_facilities.is_none() {
        if eval.outcome != Outcome::Failed {
            eval.missing_setting_or_none(&REQUIRED_LINUX_SYSLOG_FACILITIES, true);
        } else {
            eval.fact(
                format!("setting-note-{}", REQUIRED_LINUX_SYSLOG_FACILITIES.key),
                "Setting note",
                format!(
                    "{} ({}) is set to none on this test's Settings page.",
                    REQUIRED_LINUX_SYSLOG_FACILITIES.label, REQUIRED_LINUX_SYSLOG_FACILITIES.key
                ),
            );
        }
    }
    if !alerting_configured {
        if eval.outcome != Outcome::Failed {
            eval.undecided();
            eval.note_setting_not_set(REQUIRED_SCHEDULED_QUERY_RULES.key);
            eval.note_setting_not_set(SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key);
            eval.fact(
                "missing-setting-alerting-or-siem".to_owned(),
                "Setting not set",
                format!(
                    "Neither {} ({}) nor {} ({}) is configured. Set at least one on this test's Settings page.",
                    REQUIRED_SCHEDULED_QUERY_RULES.label,
                    REQUIRED_SCHEDULED_QUERY_RULES.key,
                    SIEM_LOG_ANALYTICS_WORKSPACE_IDS.label,
                    SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key
                ),
            );
        } else {
            eval.fact(
                "setting-note-alerting-or-siem".to_owned(),
                "Setting note",
                format!(
                    "Neither {} ({}) nor {} ({}) is configured on this test's Settings page.",
                    REQUIRED_SCHEDULED_QUERY_RULES.label,
                    REQUIRED_SCHEDULED_QUERY_RULES.key,
                    SIEM_LOG_ANALYTICS_WORKSPACE_IDS.label,
                    SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key
                ),
            );
        }
    }

    // Non-trimmable internet-facing (ISM-1906) vs non-internet-facing (ISM-1907) segmentation summary
    let inet_total = inet_counts.total();
    let int_total = int_counts.total();
    let total_running = inet_total.and_then(|a| int_total.and_then(|b| a.checked_add(b)));
    let summary_detail = match (total_running, inet_total, int_total) {
        (Some(total), Some(inet), Some(internal)) => format!(
            "Running VMs: {total} total — internet-facing (ISM-1906): {inet} ({} Windows, {} Linux; {} compliant, {} non-compliant, {} unverified); non-internet-facing (ISM-1907): {internal} ({} Windows, {} Linux; {} compliant, {} non-compliant, {} unverified). Read at {read_time}.",
            inet_counts.windows,
            inet_counts.linux,
            inet_counts.compliant,
            inet_counts.non_compliant,
            inet_counts.unverified,
            int_counts.windows,
            int_counts.linux,
            int_counts.compliant,
            int_counts.non_compliant,
            int_counts.unverified,
        ),
        _ => {
            has_source_gap = true;
            eval.undecided();
            format!("Running VM counts overflowed during aggregation. Read at {read_time}.")
        }
    };
    eval.fact(
        "vm-exposure-summary".to_owned(),
        "VM exposure segmentation",
        summary_detail,
    );

    eval.trimmable.extend(failing_facts);
    eval.trimmable.extend(undecided_facts);
    eval.trimmable.extend(passing_facts);
    eval.trimmable.extend(observed_rule_facts);

    let running_vms: Vec<RecordedVm> = recorded_vms_set.into_iter().collect();
    let vm_workspaces: BTreeSet<&str> = running_vms
        .iter()
        .flat_map(|vm| {
            vm.windows_logs
                .iter()
                .map(|ws| ws.workspace_id.as_str())
                .chain(vm.syslog.iter().map(|ws| ws.workspace_id.as_str()))
        })
        .collect();
    let active_covered_workspaces: Vec<String> = vm_workspaces
        .iter()
        .copied()
        .filter(|ws_id| workspace_covered_by_active(ws_id))
        .map(str::to_owned)
        .collect();
    let unknown_enabled_covered_workspaces: Vec<String> = vm_workspaces
        .iter()
        .copied()
        .filter(|ws_id| workspace_maybe_monitored(ws_id))
        .map(str::to_owned)
        .collect();

    let inputs = ServerLogAlertsInputs {
        has_source_gap,
        has_dcr_list_gap,
        has_alert_rules_gap,
        has_unresolved_vm,
        running_vms,
        alert_patterns,
        active_covered_workspaces,
        unknown_enabled_covered_workspaces,
    };
    eval.judged = Some(to_judged_value(&ServerLogAlertsJudged::Evaluated(inputs)));
    eval
}

// ---------------------------------------------------------------------------
// Unit, fixture, pagination/429, and offline replay tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::{
        azure::{
            Parameters,
            collect::{self, Refusal, Subscription, VirtualMachines},
            rules::{self, EssentialEightSettings},
            source::{Fetch, Listing, RESOURCE_MANAGER, SourceError},
        },
        connector_contract::{CheckResult, CoverageReason, CoverageState, portable},
        test_settings::Value as SettingValue,
    };

    const SUB: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
    const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";

    const VM_WIN_PUB: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-win-web";
    const VM_WIN_INT: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-win-app";
    const VM_LIN_PUB: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-lin-web";
    const VM_LIN_INT: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-lin-app";
    const VM_LIN_STOPPED: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Compute/virtualMachines/nw-lin-off";

    const NIC_WIN_PUB: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/networkInterfaces/nic-win-web";
    const NIC_WIN_INT: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/networkInterfaces/nic-win-app";
    const NIC_LIN_PUB: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/networkInterfaces/nic-lin-web";
    const NIC_LIN_INT: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/networkInterfaces/nic-lin-app";

    const PIP_WIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/publicIPAddresses/pip-win-web";
    const LB_PUB: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/loadBalancers/lb-pub";
    const LB_POOL: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/loadBalancers/lb-pub/backendAddressPools/pool-lin";

    const DCR_WIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.Insights/dataCollectionRules/dcr-win-sec";
    const DCR_LIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.Insights/dataCollectionRules/dcr-lin-sec";
    const DCR_REMOTE: &str = "/subscriptions/99999999-aaaa-4bbb-8ccc-dddddddddddd/resourceGroups/central-ops/providers/Microsoft.Insights/dataCollectionRules/dcr-central-sec";

    const LAW_WIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.OperationalInsights/workspaces/law-win";
    const LAW_LIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.OperationalInsights/workspaces/law-lin";
    const LAW_SIEM: &str = "/subscriptions/99999999-aaaa-4bbb-8ccc-dddddddddddd/resourceGroups/sec-ops/providers/Microsoft.OperationalInsights/workspaces/law-sentinel";
    const AG_SEC: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/microsoft.insights/actiongroups/secops-ag";

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 10, 8, 30, 0).unwrap()
    }

    fn base_snapshot() -> Snapshot {
        let mut snap = Snapshot::refused(
            Subscription {
                id: SUB.to_owned(),
                name: "Northwind Production".to_owned(),
            },
            Refusal::OtherTenant,
        );
        snap.refusal = None;
        snap
    }

    fn vm_json(id: &str, name: &str, os_type: &str, nic_id: Option<&str>) -> Value {
        let nics: Vec<Value> = nic_id.into_iter().map(|n| json!({ "id": n })).collect();
        json!({
            "id": id,
            "name": name,
            "properties": {
                "storageProfile": { "osDisk": { "osType": os_type } },
                "networkProfile": { "networkInterfaces": nics }
            }
        })
    }

    fn running_view() -> Result<Value, SourceError> {
        Ok(json!({
            "statuses": [
                { "code": "ProvisioningState/succeeded" },
                { "code": "PowerState/running" }
            ]
        }))
    }

    fn deallocated_view() -> Result<Value, SourceError> {
        Ok(json!({
            "statuses": [
                { "code": "ProvisioningState/succeeded" },
                { "code": "PowerState/deallocated" }
            ]
        }))
    }

    fn dcr_assoc(dcr_id: &str) -> Listing {
        Listing {
            items: vec![json!({
                "name": "assoc-1",
                "properties": { "dataCollectionRuleId": dcr_id }
            })],
            gap: None,
        }
    }

    fn win_dcr(id: &str, name: &str, xpaths: &[&str], law_id: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "properties": {
                "dataSources": {
                    "windowsEventLogs": [{
                        "name": "win-sec",
                        "streams": ["Microsoft-Event"],
                        "xPathQueries": xpaths
                    }]
                },
                "destinations": {
                    "logAnalytics": [{ "name": "law-dest", "workspaceResourceId": law_id }]
                },
                "dataFlows": [{
                    "streams": ["Microsoft-Event"],
                    "destinations": ["law-dest"]
                }]
            }
        })
    }

    fn lin_dcr(id: &str, name: &str, facilities: &[&str], law_id: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "properties": {
                "dataSources": {
                    "syslog": [{
                        "name": "lin-sec",
                        "streams": ["Microsoft-Syslog"],
                        "facilityNames": facilities,
                        "logLevels": ["Info", "Notice", "Warning", "Error", "Critical", "Alert", "Emergency"]
                    }]
                },
                "destinations": {
                    "logAnalytics": [{ "name": "law-dest", "workspaceResourceId": law_id }]
                },
                "dataFlows": [{
                    "streams": ["Microsoft-Syslog"],
                    "destinations": ["law-dest"]
                }]
            }
        })
    }

    fn alert_rule(name: &str, enabled: bool, scopes: &[&str], action_groups: &[&str]) -> Value {
        json!({
            "id": format!("/subscriptions/{SUB}/resourceGroups/nw-ops/providers/Microsoft.Insights/scheduledQueryRules/{name}"),
            "name": name,
            "properties": {
                "displayName": name,
                "enabled": enabled,
                "scopes": scopes,
                "evaluationFrequency": "PT5M",
                "windowSize": "PT15M",
                "actions": { "actionGroups": action_groups },
                "criteria": {
                    "allOf": [{
                        "query": "SENSITIVE_KQL_CANARY_NEVER_LEAK | where EventID == 4625"
                    }]
                }
            }
        })
    }

    fn alert_rule_with_types(
        name: &str,
        enabled: bool,
        scopes: &[&str],
        target_types: Option<&[&str]>,
        kind: Option<Value>,
        action_groups: &[&str],
    ) -> Value {
        let mut rule = alert_rule(name, enabled, scopes, action_groups);
        if let Some(types) = target_types {
            rule["properties"]["targetResourceTypes"] = json!(types);
        }
        if let Some(kind_val) = kind {
            rule["kind"] = kind_val;
        }
        rule
    }

    fn readdress(mut bundle: portable::Bundle) -> portable::Bundle {
        let mut doc = bundle.record.clone();
        doc.sort_all_objects();
        let digest = Sha256::digest(serde_json::to_vec(&doc).unwrap());
        bundle.check_id = format!(
            "{}-{}",
            RULE.check_prefix,
            open_compliance_core::canonical_json::hex_lower(digest)
        );
        bundle
    }

    fn assert_tampered_refused(bundle: portable::Bundle) {
        assert!(readdress(bundle).replay_judged([RULE], &[JUDGE]).is_err());
    }

    fn assert_fits_and_verifies(check: &CheckResult, expected: Outcome) -> portable::Bundle {
        assert_eq!(check.outcome(), expected);
        assert!(portable::fits("northwind", check));
        let bundle = portable::export("northwind", check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(bytes.len() <= portable::MAX_BYTES);
        let digest = format!(
            "sha256:{}",
            open_compliance_core::canonical_json::hex_lower(Sha256::digest(&bytes))
        );
        let verified =
            portable::verify_judged(bytes.as_slice(), &digest, [RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, expected);
        bundle
    }

    fn compliant_snapshot() -> Snapshot {
        let mut snap = base_snapshot();
        snap.virtual_machines = VirtualMachines {
            vms: Listing {
                items: vec![
                    vm_json(VM_WIN_PUB, "nw-win-web", "Windows", Some(NIC_WIN_PUB)),
                    vm_json(VM_WIN_INT, "nw-win-app", "Windows", Some(NIC_WIN_INT)),
                    vm_json(VM_LIN_PUB, "nw-lin-web", "Linux", Some(NIC_LIN_PUB)),
                    vm_json(VM_LIN_INT, "nw-lin-app", "Linux", Some(NIC_LIN_INT)),
                    vm_json(VM_LIN_STOPPED, "nw-lin-off", "Linux", None),
                ],
                gap: None,
            },
            instance_views: vec![
                running_view(),
                running_view(),
                running_view(),
                running_view(),
                deallocated_view(),
            ],
            dcr_associations: vec![
                dcr_assoc(DCR_WIN),
                dcr_assoc(DCR_WIN),
                dcr_assoc(DCR_LIN),
                dcr_assoc(DCR_LIN),
                Listing::default(),
            ],
        };
        snap.network_interfaces = Listing {
            items: vec![
                json!({
                    "id": NIC_WIN_PUB,
                    "name": "nic-win-web",
                    "properties": {
                        "virtualMachine": { "id": VM_WIN_PUB },
                        "ipConfigurations": [{ "properties": { "publicIPAddress": { "id": PIP_WIN } } }]
                    }
                }),
                json!({
                    "id": NIC_WIN_INT,
                    "name": "nic-win-app",
                    "properties": {
                        "virtualMachine": { "id": VM_WIN_INT },
                        "ipConfigurations": [{ "properties": {} }]
                    }
                }),
                json!({
                    "id": NIC_LIN_PUB,
                    "name": "nic-lin-web",
                    "properties": {
                        "virtualMachine": { "id": VM_LIN_PUB },
                        "ipConfigurations": [{
                            "properties": {
                                "loadBalancerBackendAddressPools": [{ "id": LB_POOL }]
                            }
                        }]
                    }
                }),
                json!({
                    "id": NIC_LIN_INT,
                    "name": "nic-lin-app",
                    "properties": {
                        "virtualMachine": { "id": VM_LIN_INT },
                        "ipConfigurations": [{ "properties": {} }]
                    }
                }),
            ],
            gap: None,
        };
        snap.public_ip_addresses = Listing {
            items: vec![json!({
                "id": PIP_WIN,
                "name": "pip-win-web",
                "properties": { "ipConfiguration": { "id": format!("{NIC_WIN_PUB}/ipConfigurations/ipconfig1") } }
            })],
            gap: None,
        };
        snap.load_balancers = Listing {
            items: vec![json!({
                "id": LB_PUB,
                "name": "lb-pub",
                "properties": {
                    "frontendIPConfigurations": [{
                        "id": format!("{LB_PUB}/frontendIPConfigurations/fe-pub"),
                        "properties": { "publicIPAddress": { "id": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/publicIPAddresses/pip-lb" } }
                    }],
                    "backendAddressPools": [{
                        "id": LB_POOL,
                        "properties": {}
                    }]
                }
            })],
            gap: None,
        };
        snap.data_collection_rules = Listing {
            items: vec![
                win_dcr(DCR_WIN, "dcr-win-sec", &["Security!*"], LAW_WIN),
                lin_dcr(
                    DCR_LIN,
                    "dcr-lin-sec",
                    &["auth", "authpriv", "syslog"],
                    LAW_LIN,
                ),
            ],
            gap: None,
        };
        snap.scheduled_query_rules = Listing {
            items: vec![
                alert_rule("sec-win-alert", true, &[LAW_WIN], &[AG_SEC]),
                alert_rule("sec-lin-alert", true, &[LAW_LIN], &[AG_SEC]),
            ],
            gap: None,
        };
        snap
    }

    fn settings_with_rules(rules_list: &[&str]) -> Settings {
        Settings::defaults(PARAMETERS.parameters).with_for(
            PARAMETERS.parameters,
            REQUIRED_SCHEDULED_QUERY_RULES.key,
            SettingValue::Names {
                names: rules_list.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
    }

    fn settings_with_siem(workspaces: &[&str]) -> Settings {
        Settings::defaults(PARAMETERS.parameters).with_for(
            PARAMETERS.parameters,
            SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key,
            SettingValue::Names {
                names: workspaces.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
    }

    fn run_check(snapshot: &Snapshot, settings: &Settings) -> CheckResult {
        let now = fixed_now();
        let mut e8 = EssentialEightSettings::defaults();
        e8.server_log_alerts = settings.clone();
        rules::results("northwind", snapshot, &Parameters::default(), &e8, now, now)
            .into_iter()
            .find(|r| r.collection().rule.id == RULE.id)
            .expect("server_log_alerts rule must be returned by rules::results")
    }

    fn assert_replays(check: &CheckResult, expected: Outcome) {
        assert_eq!(check.outcome(), expected);
        let bundle = portable::export("northwind", check).unwrap();
        let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
        assert_eq!(verified.outcome, expected);
    }

    fn all_details(check: &CheckResult) -> String {
        check
            .observations()
            .iter()
            .map(|o| format!("{}={}:{}", o.key, o.label, o.detail))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn pass_windows_and_linux_internet_and_internal_vms_with_dcrs_and_active_alert_rules() {
        let snap = compliant_snapshot();
        let settings = settings_with_rules(&["sec-*"]);
        let check = run_check(&snap, &settings);

        assert_replays(&check, Outcome::Passed);
        assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

        let text = all_details(&check);
        // Segmentation clearly recorded for ISM-1906 and ISM-1907
        assert!(text.contains("internet-facing (ISM-1906): 2 (1 Windows, 1 Linux; 2 compliant, 0 non-compliant, 0 unverified)"));
        assert!(text.contains("non-internet-facing (ISM-1907): 2 (1 Windows, 1 Linux; 2 compliant, 0 non-compliant, 0 unverified)"));
        // Per-VM evidence fields
        assert!(text.contains(VM_WIN_PUB));
        assert!(text.contains(VM_LIN_PUB));
        assert!(text.contains("OS=Windows, exposure=internet-facing"));
        assert!(text.contains("OS=Linux, exposure=internet-facing"));
        assert!(text.contains("OS=Windows, exposure=non-internet-facing"));
        assert!(text.contains("OS=Linux, exposure=non-internet-facing"));
        assert!(text.contains("routed windowsEventLogs streams=[microsoft-event]"));
        assert!(text.contains("routed syslog streams=[microsoft-syslog]"));
        // Per-alert-rule evidence fields
        assert!(text.contains("sec-win-alert: enabled=true"));
        assert!(text.contains("evaluationFrequency=PT5M, windowSize=PT15M"));
        assert!(text.contains(AG_SEC));
        assert!(text.contains("readAt=2026-12-10T08:30:00+00:00"));
        // Stopped VM was skipped, not failed
        assert!(text.contains("nw-lin-off"));
        assert!(text.contains("stopped or deallocated; skipped"));
        // No KQL query content or secret leaked anywhere in the exported record
        let exported_json =
            serde_json::to_string(&portable::export("northwind", &check).unwrap()).unwrap();
        assert!(!exported_json.contains("SENSITIVE_KQL_CANARY_NEVER_LEAK"));
    }

    #[test]
    fn fail_linux_vm_missing_syslog_dcr_association_or_facility() {
        // 1. Linux VM missing any DCR association -> Failed
        let mut snap = compliant_snapshot();
        snap.virtual_machines.dcr_associations[3] = Listing::default();
        let settings = settings_with_rules(&["sec-*"]);
        let check = run_check(&snap, &settings);
        assert_replays(&check, Outcome::Failed);
        assert!(
            all_details(&check)
                .contains("no Azure Monitor Data Collection Rule associated for Linux")
        );

        // 2. Linux VM associated with DCR missing authpriv facility -> Failed
        let mut snap2 = compliant_snapshot();
        snap2.data_collection_rules.items[1] =
            lin_dcr(DCR_LIN, "dcr-lin-partial", &["auth", "syslog"], LAW_LIN);
        let check2 = run_check(&snap2, &settings);
        assert_replays(&check2, Outcome::Failed);
        assert!(all_details(&check2).contains("authpriv"));

        // 3. Linux VM with syslog wildcard "*" passes
        let mut snap3 = compliant_snapshot();
        snap3.data_collection_rules.items[1] = lin_dcr(DCR_LIN, "dcr-lin-all", &["*"], LAW_LIN);
        let check3 = run_check(&snap3, &settings);
        assert_replays(&check3, Outcome::Passed);
    }

    #[test]
    fn fail_scheduled_query_rule_disabled_empty_action_groups_unscoped_or_missing() {
        let settings = settings_with_rules(&["sec-win-alert", "sec-lin-alert"]);

        // 1. enabled = false -> Failed
        let mut snap_disabled = compliant_snapshot();
        snap_disabled.scheduled_query_rules.items[0] =
            alert_rule("sec-win-alert", false, &[LAW_WIN], &[AG_SEC]);
        let check = run_check(&snap_disabled, &settings);
        assert_replays(&check, Outcome::Failed);
        assert!(all_details(&check).contains("enabled is false"));

        // 2. empty actionGroups -> Failed
        let mut snap_no_ag = compliant_snapshot();
        snap_no_ag.scheduled_query_rules.items[1] =
            alert_rule("sec-lin-alert", true, &[LAW_LIN], &[]);
        let check = run_check(&snap_no_ag, &settings);
        assert_replays(&check, Outcome::Failed);
        assert!(all_details(&check).contains("actions.actionGroups is empty"));

        // 3. Active rules exist, but neither scopes LAW_LIN -> Failed
        let mut snap_unscoped = compliant_snapshot();
        snap_unscoped.scheduled_query_rules.items[1] =
            alert_rule("sec-lin-alert", true, &[LAW_WIN], &[AG_SEC]);
        let check = run_check(&snap_unscoped, &settings);
        assert_replays(&check, Outcome::Failed);
        assert!(
            all_details(&check)
                .contains("neither covered by an active matching Scheduled Query Rule")
        );

        // 4. Required rule name absent -> Failed
        let settings_missing = settings_with_rules(&["sec-win-alert", "does-not-exist"]);
        let check = run_check(&compliant_snapshot(), &settings_missing);
        assert_replays(&check, Outcome::Failed);
        assert!(all_details(&check).contains("does-not-exist"));
    }

    #[test]
    fn insufficient_evidence_on_unreadable_cross_subscription_dcr_403_and_pass_when_readable() {
        let settings = settings_with_rules(&["sec-*"]);

        // Unreadable cross-subscription DCR (403) -> InsufficientEvidence
        let mut snap_403 = compliant_snapshot();
        snap_403.virtual_machines.dcr_associations[2] = dcr_assoc(DCR_REMOTE);
        snap_403.referenced_dcrs.insert(
            normalize_arm_id(DCR_REMOTE),
            Err(SourceError::PermissionDenied),
        );
        let check_403 = run_check(&snap_403, &settings);
        assert_replays(&check_403, Outcome::InsufficientEvidence);
        assert_eq!(
            check_403.collection().coverage.state(),
            CoverageState::Partial
        );
        assert!(
            check_403
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );

        // Readable cross-subscription DCR -> Passed
        let mut snap_ok = compliant_snapshot();
        snap_ok.virtual_machines.dcr_associations[2] = dcr_assoc(DCR_REMOTE);
        snap_ok.referenced_dcrs.insert(
            normalize_arm_id(DCR_REMOTE),
            Ok(lin_dcr(
                DCR_REMOTE,
                "dcr-central-sec",
                &["auth", "authpriv", "syslog"],
                LAW_LIN,
            )),
        );
        let check_ok = run_check(&snap_ok, &settings);
        assert_replays(&check_ok, Outcome::Passed);
    }

    #[test]
    fn declared_siem_workspace_path_passes_ignoring_disabled_rules_and_fails_on_unmonitored_law() {
        // All VMs route required logs to LAW_SIEM; subscription has a disabled alert rule -> Passed
        let mut snap = compliant_snapshot();
        snap.data_collection_rules.items = vec![
            win_dcr(DCR_WIN, "dcr-win-siem", &["Security!*"], LAW_SIEM),
            lin_dcr(
                DCR_LIN,
                "dcr-lin-siem",
                &["auth", "authpriv", "syslog"],
                LAW_SIEM,
            ),
        ];
        snap.scheduled_query_rules.items = vec![alert_rule("old-rule", false, &[LAW_SIEM], &[])];
        let settings = settings_with_siem(&[LAW_SIEM]);
        let check = run_check(&snap, &settings);
        assert_replays(&check, Outcome::Passed);

        // Windows VM routes Security!* to LAW_WIN (undeclared) while only unrelated Perf goes to LAW_SIEM -> Failed
        let mut snap_wrong_ws = snap.clone();
        snap_wrong_ws.data_collection_rules.items[0] = json!({
            "id": DCR_WIN,
            "name": "dcr-win-split",
            "properties": {
                "dataSources": {
                    "windowsEventLogs": [{
                        "name": "win-sec",
                        "streams": ["Microsoft-Event"],
                        "xPathQueries": ["Security!*"]
                    }],
                    "performanceCounters": [{
                        "name": "perf",
                        "streams": ["Microsoft-Perf"]
                    }]
                },
                "destinations": {
                    "logAnalytics": [
                        { "name": "law-unmonitored", "workspaceResourceId": LAW_WIN },
                        { "name": "law-siem", "workspaceResourceId": LAW_SIEM }
                    ]
                },
                "dataFlows": [
                    { "streams": ["Microsoft-Event"], "destinations": ["law-unmonitored"] },
                    { "streams": ["Microsoft-Perf"], "destinations": ["law-siem"] }
                ]
            }
        });
        let check_wrong = run_check(&snap_wrong_ws, &settings);
        assert_replays(&check_wrong, Outcome::Failed);
    }

    #[test]
    fn insufficient_evidence_when_alerting_settings_unset_or_required_channels_none() {
        let snap = compliant_snapshot();

        // Both required_scheduled_query_rules and siem_log_analytics_workspace_ids unset -> InsufficientEvidence
        let unset = Settings::defaults(PARAMETERS.parameters);
        let check_unset = run_check(&snap, &unset);
        assert_replays(&check_unset, Outcome::InsufficientEvidence);
        assert_eq!(
            check_unset.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet]
        );
        assert_eq!(
            check_unset.blocking_settings(),
            [
                REQUIRED_SCHEDULED_QUERY_RULES.key,
                SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key,
            ]
        );

        // Both set to State::None -> still InsufficientEvidence
        let both_none = unset
            .clone()
            .with_for(
                PARAMETERS.parameters,
                REQUIRED_SCHEDULED_QUERY_RULES.key,
                SettingValue::Names { names: vec![] },
            )
            .with_for(
                PARAMETERS.parameters,
                SIEM_LOG_ANALYTICS_WORKSPACE_IDS.key,
                SettingValue::Names { names: vec![] },
            );
        assert_replays(&run_check(&snap, &both_none), Outcome::InsufficientEvidence);

        // required_windows_event_xpaths set to State::None while Windows VMs run -> InsufficientEvidence
        let win_none = settings_with_rules(&["sec-*"]).with_for(
            PARAMETERS.parameters,
            REQUIRED_WINDOWS_EVENT_XPATHS.key,
            SettingValue::Names { names: vec![] },
        );
        let check_win_none = run_check(&snap, &win_none);
        assert_replays(&check_win_none, Outcome::InsufficientEvidence);
        assert_eq!(
            check_win_none.blocking_settings(),
            [REQUIRED_WINDOWS_EVENT_XPATHS.key]
        );

        // required_linux_syslog_facilities set to State::None while Linux VMs run -> InsufficientEvidence
        let lin_none = settings_with_rules(&["sec-*"]).with_for(
            PARAMETERS.parameters,
            REQUIRED_LINUX_SYSLOG_FACILITIES.key,
            SettingValue::Names { names: vec![] },
        );
        let check_lin_none = run_check(&snap, &lin_none);
        assert_replays(&check_lin_none, Outcome::InsufficientEvidence);
        assert_eq!(
            check_lin_none.blocking_settings(),
            [REQUIRED_LINUX_SYSLOG_FACILITIES.key]
        );

        // If a VM already failed DCR logging while alerting settings are unset -> Failed (NO SettingNotSet!)
        let mut snap_fail = compliant_snapshot();
        snap_fail.virtual_machines.dcr_associations[3] = Listing::default();
        let check_fail = run_check(&snap_fail, &unset);
        assert_replays(&check_fail, Outcome::Failed);
        assert!(check_fail.blocking_settings().is_empty());
        assert!(
            !check_fail
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SettingNotSet)
        );
    }

    #[test]
    fn insufficient_evidence_on_pagination_gap_429_credential_expired_and_refusal() {
        let settings = settings_with_rules(&["sec-*"]);

        // Truncated nextLink pagination on scheduledQueryRules -> InsufficientEvidence, never pass
        let mut snap_page = compliant_snapshot();
        snap_page.scheduled_query_rules.gap = Some(SourceError::PaginationGap);
        let check_page = run_check(&snap_page, &settings);
        assert_replays(&check_page, Outcome::InsufficientEvidence);
        assert!(
            check_page
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::PaginationGap)
        );

        // HTTP 429 beyond retry budget on scheduledQueryRules -> InsufficientEvidence, never pass
        let mut snap_429 = compliant_snapshot();
        snap_429.scheduled_query_rules.gap = Some(SourceError::RateLimited);
        let check_429 = run_check(&snap_429, &settings);
        assert_replays(&check_429, Outcome::InsufficientEvidence);
        assert!(
            check_429
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::RateLimit)
        );

        // Expired credential on networkInterfaces -> SourceUnavailable (NEVER MissingPermission!)
        let mut snap_401 = compliant_snapshot();
        snap_401.network_interfaces.gap = Some(SourceError::CredentialExpired);
        let check_401 = run_check(&snap_401, &settings);
        assert_replays(&check_401, Outcome::InsufficientEvidence);
        assert!(
            check_401
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SourceUnavailable)
        );
        assert!(
            !check_401
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );

        // Refused subscription -> unreadable_replay replays offline to InsufficientEvidence
        let refused = Snapshot::refused(
            Subscription {
                id: SUB.to_owned(),
                name: SUB.to_owned(),
            },
            Refusal::Unreadable(SourceError::PermissionDenied),
        );
        let check_refused = run_check(&refused, &settings);
        assert_replays(&check_refused, Outcome::InsufficientEvidence);
    }

    #[test]
    fn not_applicable_when_zero_running_vms() {
        let settings = Settings::defaults(PARAMETERS.parameters);

        // Zero VMs -> NotApplicable
        let empty = base_snapshot();
        assert_replays(&run_check(&empty, &settings), Outcome::NotApplicable);

        // Only deallocated VM -> NotApplicable
        let mut stopped = base_snapshot();
        stopped.virtual_machines = VirtualMachines {
            vms: Listing {
                items: vec![vm_json(VM_LIN_STOPPED, "nw-lin-off", "Linux", None)],
                gap: None,
            },
            instance_views: vec![deallocated_view()],
            dcr_associations: vec![Listing::default()],
        };
        assert_replays(&run_check(&stopped, &settings), Outcome::NotApplicable);
    }

    #[test]
    fn custom_windows_xpaths_and_linux_syslog_facilities_override_defaults() {
        let mut snap = compliant_snapshot();
        snap.data_collection_rules.items[0] = win_dcr(
            DCR_WIN,
            "dcr-win-custom",
            &["Security!*[System[(EventID = 4625)]]", "System!*"],
            LAW_WIN,
        );
        snap.data_collection_rules.items[1] =
            lin_dcr(DCR_LIN, "dcr-lin-custom", &["auth", "kern"], LAW_LIN);

        // Fails under defaults (Security!* and authpriv/syslog missing)
        let default_channels = settings_with_rules(&["sec-*"]);
        assert_replays(&run_check(&snap, &default_channels), Outcome::Failed);

        // Passes under matching custom overrides (whitespace normalized in XPath!)
        let custom = default_channels
            .with_for(
                PARAMETERS.parameters,
                REQUIRED_WINDOWS_EVENT_XPATHS.key,
                SettingValue::Names {
                    names: vec![
                        "  Security!*[System[(EventID=4625)]]  ".to_owned(),
                        "SYSTEM!*".to_owned(),
                    ],
                },
            )
            .with_for(
                PARAMETERS.parameters,
                REQUIRED_LINUX_SYSLOG_FACILITIES.key,
                SettingValue::Names {
                    names: vec!["KERN".to_owned(), " auth ".to_owned(), "auth".to_owned()],
                },
            );
        assert_replays(&run_check(&snap, &custom), Outcome::Passed);
    }

    #[test]
    fn parameter_validation_normalization_and_replay_tampering_refusal() {
        // Validation accepts valid values and rejects malformed ones
        assert!(REQUIRED_WINDOWS_EVENT_XPATHS.accepts(&SettingValue::Names {
            names: vec![
                "Security!*".to_owned(),
                "System!*[System[(Level=1)]]".to_owned()
            ],
        }));
        assert!(
            !REQUIRED_WINDOWS_EVENT_XPATHS.accepts(&SettingValue::Names {
                names: vec!["Security".to_owned()],
            })
        );
        assert!(
            !REQUIRED_WINDOWS_EVENT_XPATHS.accepts(&SettingValue::Names {
                names: vec!["Security!".to_owned()],
            })
        );
        assert!(
            REQUIRED_LINUX_SYSLOG_FACILITIES.accepts(&SettingValue::Names {
                names: vec![
                    "AUTH".to_owned(),
                    "authpriv".to_owned(),
                    "syslog".to_owned()
                ],
            })
        );
        assert!(
            !REQUIRED_LINUX_SYSLOG_FACILITIES.accepts(&SettingValue::Names {
                names: vec!["not-a-facility".to_owned()],
            })
        );
        assert!(
            SIEM_LOG_ANALYTICS_WORKSPACE_IDS.accepts(&SettingValue::Names {
                names: vec![LAW_SIEM.to_owned()],
            })
        );
        assert!(!SIEM_LOG_ANALYTICS_WORKSPACE_IDS.accepts(&SettingValue::Names {
            names: vec!["/subscriptions/not-a-guid/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws".to_owned()],
        }));
        assert!(
            !SIEM_LOG_ANALYTICS_WORKSPACE_IDS.accepts(&SettingValue::Names {
                names: vec![format!("{LAW_SIEM}/")],
            })
        );

        // Normalization trims, lowercases, sorts, and deduplicates
        let norm = REQUIRED_LINUX_SYSLOG_FACILITIES.normalized(SettingValue::Names {
            names: vec![" Syslog ".to_owned(), "AUTH".to_owned(), "auth".to_owned()],
        });
        assert_eq!(
            norm,
            SettingValue::Names {
                names: vec!["auth".to_owned(), "syslog".to_owned()],
            }
        );

        // PARAMETER_INPUTS wires required_linux_syslog_facilities as MultiChoice with all options
        assert_eq!(PARAMETER_INPUTS.len(), 1);
        assert_eq!(PARAMETER_INPUTS[0].rule_id, RULE.id);
        assert_eq!(
            PARAMETER_INPUTS[0].key,
            REQUIRED_LINUX_SYSLOG_FACILITIES.key
        );
        assert_eq!(PARAMETER_INPUTS[0].input.control, Control::MultiChoice);
        assert_eq!(PARAMETER_INPUTS[0].input.bounds, None);
        assert_eq!(PARAMETER_INPUTS[0].input.options, SYSLOG_FACILITIES);
        for &facility in SYSLOG_FACILITIES {
            assert!(
                REQUIRED_LINUX_SYSLOG_FACILITIES.accepts(&SettingValue::Names {
                    names: vec![facility.to_owned()],
                })
            );
        }

        // Tampered replay (forged outcome re-addressed with matching digest) must be refused!
        let check = run_check(&compliant_snapshot(), &settings_with_rules(&["sec-*"]));
        let mut bundle = portable::export("northwind", &check).unwrap();
        bundle.record["outcome"] = json!("failed");
        assert_tampered_refused(bundle);

        // Tampered alertPatterns: unsorted patterns must be refused!
        let two_pat_check = run_check(
            &compliant_snapshot(),
            &settings_with_rules(&["sec-lin-alert", "sec-win-alert"]),
        );
        let mut unsorted_pats = portable::export("northwind", &two_pat_check).unwrap();
        unsorted_pats.record["judged"]["data"]["alertPatterns"] = json!([
            {
                "pattern": "sec-win-alert",
                "matched": true,
                "hasNonCompliantRule": false,
                "hasUnknownEnabledRule": false
            },
            {
                "pattern": "sec-lin-alert",
                "matched": true,
                "hasNonCompliantRule": false,
                "hasUnknownEnabledRule": false
            }
        ]);
        assert_tampered_refused(unsorted_pats);

        // Tampered alertPatterns: mismatched pattern vs recorded settings must be refused!
        let mut wrong_pat = portable::export("northwind", &check).unwrap();
        wrong_pat.record["judged"]["data"]["alertPatterns"][0]["pattern"] = json!("other-*");
        assert_tampered_refused(wrong_pat);

        // Tampered alertPatterns: unmatched pattern with non-compliant flag must be refused!
        let mut bad_unmatched = portable::export("northwind", &check).unwrap();
        bad_unmatched.record["judged"]["data"]["alertPatterns"][0]["matched"] = json!(false);
        bad_unmatched.record["judged"]["data"]["alertPatterns"][0]["hasNonCompliantRule"] =
            json!(true);
        assert_tampered_refused(bad_unmatched);

        // Tampered activeCoveredWorkspaces: workspace not present in runningVms must be refused!
        let mut foreign_ws = portable::export("northwind", &check).unwrap();
        foreign_ws.record["judged"]["data"]["activeCoveredWorkspaces"] =
            json!([normalize_arm_id(LAW_SIEM)]);
        assert_tampered_refused(foreign_ws);

        // Tampered activeCoveredWorkspaces: unsorted workspaces must be refused!
        let mut unsorted_ws = portable::export("northwind", &check).unwrap();
        unsorted_ws.record["judged"]["data"]["activeCoveredWorkspaces"] =
            json!([normalize_arm_id(LAW_WIN), normalize_arm_id(LAW_LIN)]);
        assert_tampered_refused(unsorted_ws);

        // Tampered activeCoveredWorkspaces: non-empty when no pattern matched must be refused!
        let mut snap_unmatched = compliant_snapshot();
        snap_unmatched.scheduled_query_rules.items.clear();
        let unmatched_check = run_check(&snap_unmatched, &settings_with_rules(&["sec-*"]));
        let mut fake_active_ws = portable::export("northwind", &unmatched_check).unwrap();
        fake_active_ws.record["judged"]["data"]["activeCoveredWorkspaces"] =
            json!([normalize_arm_id(LAW_WIN)]);
        assert_tampered_refused(fake_active_ws);

        // Tampered unknownEnabledCoveredWorkspaces: non-empty without hasUnknownEnabledRule!
        let mut fake_unknown_ws = portable::export("northwind", &check).unwrap();
        fake_unknown_ws.record["judged"]["data"]["unknownEnabledCoveredWorkspaces"] =
            json!([normalize_arm_id(LAW_WIN)]);
        assert_tampered_refused(fake_unknown_ws);

        // Tampered SIEM-only record: non-empty alertPatterns or covered workspaces must be refused!
        let mut snap_siem = compliant_snapshot();
        snap_siem.data_collection_rules.items = vec![
            win_dcr(DCR_WIN, "dcr-win-siem", &["Security!*"], LAW_SIEM),
            lin_dcr(
                DCR_LIN,
                "dcr-lin-siem",
                &["auth", "authpriv", "syslog"],
                LAW_SIEM,
            ),
        ];
        let siem_check = run_check(&snap_siem, &settings_with_siem(&[LAW_SIEM]));

        let mut siem_with_pat = portable::export("northwind", &siem_check).unwrap();
        siem_with_pat.record["judged"]["data"]["alertPatterns"] = json!([{
            "pattern": "sec-*",
            "matched": true,
            "hasNonCompliantRule": false,
            "hasUnknownEnabledRule": false
        }]);
        assert_tampered_refused(siem_with_pat);

        let mut siem_with_ws = portable::export("northwind", &siem_check).unwrap();
        siem_with_ws.record["judged"]["data"]["activeCoveredWorkspaces"] =
            json!([normalize_arm_id(LAW_SIEM)]);
        assert_tampered_refused(siem_with_ws);

        let mut siem_with_unknown_ws = portable::export("northwind", &siem_check).unwrap();
        siem_with_unknown_ws.record["judged"]["data"]["unknownEnabledCoveredWorkspaces"] =
            json!([normalize_arm_id(LAW_SIEM)]);
        assert_tampered_refused(siem_with_unknown_ws);
    }

    struct PaginatedMockFetch {
        gets: HashMap<String, Result<Value, SourceError>>,
    }

    impl Fetch for PaginatedMockFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.gets
                .get(&url)
                .cloned()
                .unwrap_or_else(|| Ok(json!({ "value": [] })))
        }

        async fn post_resource_graph(&self, _body: Value) -> Result<Value, SourceError> {
            Ok(json!({ "data": [] }))
        }

        async fn get_graph(&self, _url: String) -> Result<Value, SourceError> {
            Err(SourceError::NotFound)
        }
    }

    #[tokio::test]
    async fn collect_follows_scheduled_query_rules_next_link_and_cross_sub_dcr_403() {
        let now = fixed_now();
        let page1_url = format!(
            "{RESOURCE_MANAGER}/subscriptions/{SUB}/providers/Microsoft.Insights/scheduledQueryRules?api-version={SCHEDULED_QUERY_RULES_API}"
        );
        let page2_url = format!("{page1_url}&$skiptoken=page2");

        let mut gets = HashMap::new();
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}?api-version={}",
                collect::SUBSCRIPTIONS_API
            ),
            Ok(json!({
                "subscriptionId": SUB,
                "displayName": "Northwind Production",
                "tenantId": TENANT,
                "state": "Enabled"
            })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}/providers/Microsoft.Compute/virtualMachines?api-version={}",
                collect::COMPUTE_API
            ),
            Ok(json!({
                "value": [
                    vm_json(VM_WIN_PUB, "nw-win-web", "Windows", Some(NIC_WIN_PUB)),
                    vm_json(VM_LIN_INT, "nw-lin-app", "Linux", Some(NIC_LIN_INT)),
                ]
            })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{VM_WIN_PUB}/instanceView?api-version={}",
                collect::COMPUTE_API
            ),
            running_view(),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{VM_LIN_INT}/instanceView?api-version={}",
                collect::COMPUTE_API
            ),
            running_view(),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{VM_WIN_PUB}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({ "value": [{ "name": "a1", "properties": { "dataCollectionRuleId": DCR_WIN } }] })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{VM_LIN_INT}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({ "value": [{ "name": "a2", "properties": { "dataCollectionRuleId": DCR_REMOTE } }] })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}/providers/Microsoft.Insights/dataCollectionRules?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({ "value": [win_dcr(DCR_WIN, "dcr-win-sec", &["Security!*"], LAW_WIN)] })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{DCR_REMOTE}?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(lin_dcr(
                DCR_REMOTE,
                "dcr-central-sec",
                &["auth", "authpriv", "syslog"],
                LAW_LIN,
            )),
        );
        gets.insert(
            page1_url.clone(),
            Ok(json!({
                "value": [alert_rule("sec-win-alert", true, &[LAW_WIN], &[AG_SEC])],
                "nextLink": page2_url
            })),
        );
        gets.insert(
            page2_url.clone(),
            Ok(json!({
                "value": [alert_rule("sec-lin-alert", true, &[LAW_LIN], &[AG_SEC])]
            })),
        );

        let fetch = PaginatedMockFetch { gets };
        let e8 = EssentialEightSettings::defaults();
        let snap = collect::snapshot(&fetch, SUB, TENANT, &e8, now).await;
        assert_eq!(snap.scheduled_query_rules.items.len(), 2);
        assert_eq!(snap.scheduled_query_rules.gap, None);

        let settings = settings_with_rules(&["sec-win-alert", "sec-lin-alert"]);
        let check = run_check(&snap, &settings);
        assert_replays(&check, Outcome::Passed);

        // Now simulate truncated pagination (repeated nextLink loop) -> PaginationGap -> InsufficientEvidence
        let mut loop_gets = fetch.gets.clone();
        loop_gets.insert(
            page2_url.clone(),
            Ok(json!({
                "value": [alert_rule("sec-lin-alert", true, &[LAW_LIN], &[AG_SEC])],
                "nextLink": page2_url
            })),
        );
        let loop_fetch = PaginatedMockFetch { gets: loop_gets };
        let loop_snap = collect::snapshot(&loop_fetch, SUB, TENANT, &e8, now).await;
        assert_eq!(
            loop_snap.scheduled_query_rules.gap,
            Some(SourceError::PaginationGap)
        );
        let loop_check = run_check(&loop_snap, &settings);
        assert_replays(&loop_check, Outcome::InsufficientEvidence);

        // Now simulate cross-subscription DCR returning HTTP 403 (PermissionDenied) through
        // collect::snapshot -> InsufficientEvidence with MissingPermission coverage reason.
        let mut denied_gets = fetch.gets;
        denied_gets.insert(
            format!(
                "{RESOURCE_MANAGER}{DCR_REMOTE}?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Err(SourceError::PermissionDenied),
        );
        let denied_fetch = PaginatedMockFetch { gets: denied_gets };
        let denied_snap = collect::snapshot(&denied_fetch, SUB, TENANT, &e8, now).await;
        assert_eq!(
            denied_snap
                .referenced_dcrs
                .get(&normalize_arm_id(DCR_REMOTE)),
            Some(&Err(SourceError::PermissionDenied))
        );
        let denied_check = run_check(&denied_snap, &settings);
        assert_replays(&denied_check, Outcome::InsufficientEvidence);
        assert!(
            denied_check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );
    }

    #[test]
    fn edge_cases_missing_enabled_unknown_os_instance_view_403_and_appgw_exposure() {
        let settings = settings_with_rules(&["sec-*"]);

        // 1. Required Scheduled Query Rule omits `enabled` -> InsufficientEvidence (never pass)
        let mut snap_no_enabled = compliant_snapshot();
        snap_no_enabled.scheduled_query_rules.items[0]["properties"]
            .as_object_mut()
            .unwrap()
            .remove("enabled");
        assert_replays(
            &run_check(&snap_no_enabled, &settings),
            Outcome::InsufficientEvidence,
        );

        // 2. Running VM omits OS type -> InsufficientEvidence (never pass)
        let mut snap_unknown_os = compliant_snapshot();
        snap_unknown_os.virtual_machines.vms.items[0]["properties"]["storageProfile"]["osDisk"]
            .as_object_mut()
            .unwrap()
            .remove("osType");
        assert_replays(
            &run_check(&snap_unknown_os, &settings),
            Outcome::InsufficientEvidence,
        );

        // 3. VM instanceView returns 403 -> InsufficientEvidence (never silently skipped)
        let mut snap_iv_403 = compliant_snapshot();
        snap_iv_403.virtual_machines.instance_views[4] = Err(SourceError::PermissionDenied);
        let check_iv = run_check(&snap_iv_403, &settings);
        assert_replays(&check_iv, Outcome::InsufficientEvidence);
        assert!(
            check_iv
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );

        // 4. Internal VM exposed via public Application Gateway backend pool -> classified internet-facing
        let appgw_id = format!(
            "/subscriptions/{SUB}/resourceGroups/nw-rg/providers/Microsoft.Network/applicationGateways/appgw-pub"
        );
        let appgw_pool_id = format!("{appgw_id}/backendAddressPools/pool-app");
        let mut snap_appgw = compliant_snapshot();
        snap_appgw.application_gateways = Listing {
            items: vec![json!({
                "id": appgw_id,
                "name": "appgw-pub",
                "properties": {
                    "frontendIPConfigurations": [{
                        "id": format!("{appgw_id}/frontendIPConfigurations/fe-pub"),
                        "properties": { "publicIPAddress": { "id": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-rg/providers/Microsoft.Network/publicIPAddresses/pip-appgw" } }
                    }],
                    "backendAddressPools": [{
                        "id": appgw_pool_id,
                        "properties": {
                            "backendIPConfigurations": [{
                                "id": format!("{NIC_LIN_INT}/ipConfigurations/ipconfig1")
                            }]
                        }
                    }]
                }
            })],
            gap: None,
        };
        let check_appgw = run_check(&snap_appgw, &settings);
        assert_replays(&check_appgw, Outcome::Passed);
        let text = all_details(&check_appgw);
        assert!(text.contains("internet-facing (ISM-1906): 3 (1 Windows, 2 Linux; 3 compliant, 0 non-compliant, 0 unverified)"));
        assert!(text.contains("non-internet-facing (ISM-1907): 1 (1 Windows, 0 Linux; 1 compliant, 0 non-compliant, 0 unverified)"));
    }

    #[test]
    fn target_resource_types_and_log_to_metric_rules_evaluated_and_replayed() {
        let settings = settings_with_rules(&["sec-*"]);
        let sub_scope = format!("/subscriptions/{SUB}");
        let rg_scope = format!("/subscriptions/{SUB}/resourceGroups/nw-ops");

        // Direct unit checks on parse_alert_rule_kind for all kind shapes
        assert_eq!(parse_alert_rule_kind(&json!({})), AlertRuleKind::LogAlert);
        assert_eq!(
            parse_alert_rule_kind(&json!({ "kind": null })),
            AlertRuleKind::LogAlert
        );
        assert_eq!(
            parse_alert_rule_kind(&json!({ "kind": " LogAlert " })),
            AlertRuleKind::LogAlert
        );
        assert_eq!(
            parse_alert_rule_kind(&json!({ "kind": "LogToMetric" })),
            AlertRuleKind::LogToMetric
        );
        assert_eq!(
            parse_alert_rule_kind(&json!({ "kind": "" })),
            AlertRuleKind::Other
        );
        assert_eq!(
            parse_alert_rule_kind(&json!({ "kind": "   " })),
            AlertRuleKind::Other
        );
        assert_eq!(
            parse_alert_rule_kind(&json!({ "kind": 123 })),
            AlertRuleKind::Other
        );

        // 1. Sub-scoped rule targeting KeyVault vaults does NOT cover Log Analytics -> Failed
        let mut snap_kv = compliant_snapshot();
        snap_kv.scheduled_query_rules.items = vec![alert_rule_with_types(
            "sec-kv-alert",
            true,
            &[sub_scope.as_str()],
            Some(&["Microsoft.KeyVault/vaults"]),
            Some(json!("LogAlert")),
            &[AG_SEC],
        )];
        let check_kv = run_check(&snap_kv, &settings);
        assert_replays(&check_kv, Outcome::Failed);
        let kv_details = all_details(&check_kv);
        assert!(kv_details.contains("targetResourceTypes=[microsoft.keyvault/vaults]"));

        // 2. Sub-scoped rule targeting Log Analytics workspaces covers both workspaces -> Passed
        let mut snap_sub_law = compliant_snapshot();
        snap_sub_law.scheduled_query_rules.items = vec![alert_rule_with_types(
            "sec-law-sub-alert",
            true,
            &[sub_scope.as_str()],
            Some(&["Microsoft.OperationalInsights/workspaces"]),
            Some(json!("LogAlert")),
            &[AG_SEC],
        )];
        let check_sub_law = run_check(&snap_sub_law, &settings);
        assert_replays(&check_sub_law, Outcome::Passed);
        let sub_law_details = all_details(&check_sub_law);
        let expected_type = "targetResourceTypes=[microsoft.operationalinsights/workspaces]";
        assert!(sub_law_details.contains(expected_type));

        // 3. RG-scoped rule with omitted or empty targetResourceTypes -> Failed
        let empty: &[&str] = &[];
        for empty_types in [None, Some(empty)] {
            let mut snap_rg = compliant_snapshot();
            snap_rg.scheduled_query_rules.items = vec![alert_rule_with_types(
                "sec-rg-untyped",
                true,
                &[rg_scope.as_str()],
                empty_types,
                None,
                &[AG_SEC],
            )];
            assert_replays(&run_check(&snap_rg, &settings), Outcome::Failed);
        }

        // 4. Exact workspace-scoped rule with unrelated targetResourceTypes -> Failed
        let mut snap_exact_wrong_type = compliant_snapshot();
        snap_exact_wrong_type.scheduled_query_rules.items = vec![
            alert_rule_with_types(
                "sec-win-wrong-type",
                true,
                &[LAW_WIN],
                Some(&["Microsoft.KeyVault/vaults"]),
                Some(json!("LogAlert")),
                &[AG_SEC],
            ),
            alert_rule_with_types(
                "sec-lin-alert",
                true,
                &[LAW_LIN],
                None,
                Some(json!("LogAlert")),
                &[AG_SEC],
            ),
        ];
        assert_replays(
            &run_check(&snap_exact_wrong_type, &settings),
            Outcome::Failed,
        );

        // 5. LogToMetric rule (empty actionGroups) alongside active LogAlert rules -> Passed
        let mut snap_with_metric = compliant_snapshot();
        let metric_rule = alert_rule_with_types(
            "sec-metrics",
            true,
            &[LAW_WIN],
            None,
            Some(json!("LogToMetric")),
            &[],
        );
        snap_with_metric
            .scheduled_query_rules
            .items
            .push(metric_rule);
        assert_replays(&run_check(&snap_with_metric, &settings), Outcome::Passed);

        // 6. LogToMetric rule as the ONLY rule matching sec-* -> Failed
        let mut snap_only_metric = compliant_snapshot();
        snap_only_metric.scheduled_query_rules.items = vec![alert_rule_with_types(
            "sec-metrics",
            true,
            &[LAW_WIN, LAW_LIN],
            None,
            Some(json!("LogToMetric")),
            &[AG_SEC],
        )];
        assert_replays(&run_check(&snap_only_metric, &settings), Outcome::Failed);

        // 7. Empty, whitespace, or non-string kind treated as Other (excluded as non-alerting)
        for bad_kind_val in [json!(""), json!("   "), json!(123)] {
            let mut snap_only_other = compliant_snapshot();
            snap_only_other.scheduled_query_rules.items = vec![alert_rule_with_types(
                "sec-bad-kind",
                true,
                &[LAW_WIN, LAW_LIN],
                None,
                Some(bad_kind_val.clone()),
                &[AG_SEC],
            )];
            assert_replays(&run_check(&snap_only_other, &settings), Outcome::Failed);

            let mut snap_with_other = compliant_snapshot();
            let other_rule = alert_rule_with_types(
                "sec-bad-kind",
                false,
                &[LAW_WIN],
                None,
                Some(bad_kind_val),
                &[],
            );
            snap_with_other.scheduled_query_rules.items.push(other_rule);
            assert_replays(&run_check(&snap_with_other, &settings), Outcome::Passed);
        }
    }

    #[test]
    fn large_scheduled_query_rule_sets_fit_portable_max_bytes_and_replay() {
        let unrelated_rules: Vec<Value> = (0..350usize)
            .map(|i| {
                alert_rule(
                    &format!("ops-metric-alert-{i:04}"),
                    true,
                    &[LAW_WIN],
                    &[AG_SEC],
                )
            })
            .collect();

        // 1. 350 unrelated Scheduled Query Rules in SIEM-only mode -> fits & verifies cleanly;
        //    alertPatterns and covered workspace fields omitted in judged JSON.
        let mut snap_siem = compliant_snapshot();
        snap_siem.data_collection_rules.items = vec![
            win_dcr(DCR_WIN, "dcr-win-siem", &["Security!*"], LAW_SIEM),
            lin_dcr(
                DCR_LIN,
                "dcr-lin-siem",
                &["auth", "authpriv", "syslog"],
                LAW_SIEM,
            ),
        ];
        snap_siem.scheduled_query_rules.items = unrelated_rules.clone();
        let check_siem = run_check(&snap_siem, &settings_with_siem(&[LAW_SIEM]));
        let bundle_siem = assert_fits_and_verifies(&check_siem, Outcome::Passed);
        let judged_siem = &bundle_siem.record["judged"]["data"];
        assert!(judged_siem.get("alertPatterns").is_none());
        assert!(judged_siem.get("activeCoveredWorkspaces").is_none());
        assert!(judged_siem.get("unknownEnabledCoveredWorkspaces").is_none());
        assert!(
            check_siem
                .observations()
                .iter()
                .any(|o| o.key == "observations-not-listed")
        );

        // 2. 350 unrelated rules + 2 matching sec-* rules -> fits & verifies cleanly.
        let mut snap_mixed = compliant_snapshot();
        snap_mixed
            .scheduled_query_rules
            .items
            .extend(unrelated_rules);
        let settings_sec = settings_with_rules(&["sec-*"]);
        let check_mixed = run_check(&snap_mixed, &settings_sec);
        let bundle_mixed = assert_fits_and_verifies(&check_mixed, Outcome::Passed);
        let judged_mixed = &bundle_mixed.record["judged"]["data"];
        assert_eq!(judged_mixed["alertPatterns"].as_array().unwrap().len(), 1);
        let mixed_ws = judged_mixed["activeCoveredWorkspaces"].as_array().unwrap();
        assert_eq!(mixed_ws.len(), 2);

        // 3. 350 rules ALL matching sec-* -> O(P + W) judged inputs stay compact, fits & verifies!
        let mut snap_all_match = compliant_snapshot();
        snap_all_match.scheduled_query_rules.items = (0..350usize)
            .map(|i| {
                let ws = if i.is_multiple_of(2) {
                    LAW_WIN
                } else {
                    LAW_LIN
                };
                alert_rule(&format!("sec-bulk-alert-{i:04}"), true, &[ws], &[AG_SEC])
            })
            .collect();
        let check_all = run_check(&snap_all_match, &settings_sec);
        let bundle_all = assert_fits_and_verifies(&check_all, Outcome::Passed);
        let judged_all = &bundle_all.record["judged"]["data"];
        assert_eq!(judged_all["alertPatterns"].as_array().unwrap().len(), 1);
        let all_ws = judged_all["activeCoveredWorkspaces"].as_array().unwrap();
        assert_eq!(all_ws.len(), 2);
    }

    #[tokio::test]
    async fn arm_id_trailing_space_slash_and_dcra_trailing_slash_normalize_and_replay() {
        let settings = settings_with_rules(&["sec-*"]);

        // 1. Workspace ID and alert rule scope with trailing " /" normalize without leaving
        //    trailing spaces and verify cleanly via portable::verify_judged.
        let mut snap = compliant_snapshot();
        let law_win_dirty = format!("{LAW_WIN} /");
        let law_lin_dirty = format!("{LAW_LIN} /");
        snap.data_collection_rules.items = vec![
            win_dcr(DCR_WIN, "dcr-win-sec", &["Security!*"], &law_win_dirty),
            lin_dcr(
                DCR_LIN,
                "dcr-lin-sec",
                &["auth", "authpriv", "syslog"],
                &law_lin_dirty,
            ),
        ];
        snap.scheduled_query_rules.items = vec![
            alert_rule("sec-win-alert", true, &[law_win_dirty.as_str()], &[AG_SEC]),
            alert_rule("sec-lin-alert", true, &[law_lin_dirty.as_str()], &[AG_SEC]),
        ];
        let check = run_check(&snap, &settings);
        assert_fits_and_verifies(&check, Outcome::Passed);

        // 2. Cross-subscription DCRA with trailing "/" resolves via collect::snapshot and passes.
        let now = fixed_now();
        let mut gets = HashMap::new();
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}?api-version={}",
                collect::SUBSCRIPTIONS_API
            ),
            Ok(json!({
                "subscriptionId": SUB,
                "displayName": "Northwind Production",
                "tenantId": TENANT,
                "state": "Enabled"
            })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}/providers/Microsoft.Compute/virtualMachines?api-version={}",
                collect::COMPUTE_API
            ),
            Ok(json!({
                "value": [vm_json(VM_LIN_INT, "nw-lin-app", "Linux", Some(NIC_LIN_INT))]
            })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{VM_LIN_INT}/instanceView?api-version={}",
                collect::COMPUTE_API
            ),
            running_view(),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{VM_LIN_INT}/providers/Microsoft.Insights/dataCollectionRuleAssociations?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(json!({
                "value": [{
                    "name": "a-trailing-slash",
                    "properties": { "dataCollectionRuleId": format!("{DCR_REMOTE}/") }
                }]
            })),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}{DCR_REMOTE}?api-version={}",
                collect::MONITOR_DCR_API
            ),
            Ok(lin_dcr(
                DCR_REMOTE,
                "dcr-central-sec",
                &["auth", "authpriv", "syslog"],
                LAW_LIN,
            )),
        );
        gets.insert(
            format!(
                "{RESOURCE_MANAGER}/subscriptions/{SUB}/providers/Microsoft.Insights/scheduledQueryRules?api-version={SCHEDULED_QUERY_RULES_API}"
            ),
            Ok(json!({
                "value": [alert_rule("sec-lin-alert", true, &[LAW_LIN], &[AG_SEC])]
            })),
        );

        let fetch = PaginatedMockFetch { gets };
        let e8 = EssentialEightSettings::defaults();
        let collected = collect::snapshot(&fetch, SUB, TENANT, &e8, now).await;
        assert!(
            collected
                .referenced_dcrs
                .get(&normalize_arm_id(DCR_REMOTE))
                .is_some_and(Result::is_ok)
        );
        let collected_check = run_check(&collected, &settings);
        assert_fits_and_verifies(&collected_check, Outcome::Passed);
    }
}
