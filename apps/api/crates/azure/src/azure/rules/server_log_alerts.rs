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

/// The virtual machines this test passes over because they do not run, named as its failures name
/// them.
pub(super) fn stopped_vms(snapshot: &Snapshot) -> Vec<String> {
    let machines = &snapshot.virtual_machines;
    machines
        .vms
        .items
        .iter()
        .zip(&machines.instance_views)
        .filter(|(_, view)| {
            view.as_ref()
                .is_ok_and(|view| matches!(vm_power_state(view), VmPowerState::NotRunning))
        })
        .filter_map(|(vm, _)| vm["id"].as_str().map(normalize_arm_id))
        .collect()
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
    arm_id: Option<String>,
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
            arm_id: rule_item["id"].as_str().map(str::to_owned),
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
                eval.fail_id(pr.arm_id.as_deref());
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
                eval.fail_resource(vm);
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
                eval.fail_resource(vm);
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
                eval.fail_resource(vm);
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
        eval.undecided();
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
        eval.undecided();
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
        eval.undecided();
        if eval.outcome != Outcome::Failed {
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

    use super::*;
    use crate::{
        azure::{
            Parameters,
            collect::{Refusal, Subscription, VirtualMachines},
            rules::{self, EssentialEightSettings},
            source::{Listing, SourceError},
        },
        connector_contract::{
            CheckResult, CoverageReason, portable, untested::passes_once_stopped,
        },
        test_settings::Value as SettingValue,
    };

    const SUB: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";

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

    const LAW_WIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.OperationalInsights/workspaces/law-win";
    const LAW_LIN: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/nw-ops/providers/Microsoft.OperationalInsights/workspaces/law-lin";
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

        // Expired credential on networkInterfaces -> CredentialRefused (NEVER MissingPermission!)
        let mut snap_401 = compliant_snapshot();
        snap_401.network_interfaces.gap = Some(SourceError::CredentialExpired);
        let check_401 = run_check(&snap_401, &settings);
        assert_replays(&check_401, Outcome::InsufficientEvidence);
        assert!(
            check_401
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::CredentialRefused)
        );
        assert!(
            !check_401
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );

        // A pass says it passed over the machine that is stopped, and that failed while it ran.
        let mut snap_running = compliant_snapshot();
        *snap_running
            .virtual_machines
            .instance_views
            .last_mut()
            .unwrap() = running_view();
        let stopped = passes_once_stopped(
            &[run_check(&snap_running, &settings)],
            &[run_check(&compliant_snapshot(), &settings)],
        );
        assert_eq!(stopped.len(), 1);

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
}
