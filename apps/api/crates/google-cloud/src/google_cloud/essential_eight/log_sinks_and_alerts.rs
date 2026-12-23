//! `google-cloud.logging-sinks-and-alerts`: server event logs reach a central log store or SIEM
//! through an enabled Cloud Logging sink, or are watched by enabled log-based Cloud Monitoring
//! alert policies that notify someone (partial automated evidence for ISM-1906 and ISM-1907).
//!
//! Which sink destinations count as central, and which alert policies are required, belong to
//! the operator: both start unset, and the rule returns `insufficient_evidence` until at least
//! one of them is set or a configured path already passes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::{
    collect::Snapshot,
    rules::{Fact, RuleEvaluation, gap_facts, listed, rule},
    source::SourceError,
};
use super::{
    JudgedPayload, LogProbe, PARAMETERS, ParsedSinkFilter, Tri, finalize_judged, is_required_sink,
    parse_active_sink_exclusions, parse_judged, parse_sink_inclusion, push_unique_gaps,
    running_vms, sink_display_name, vm_is_internet_facing, with_setting_not_set,
};
use crate::{
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::Judged,
    },
    test_settings::{self, Kind, Parameter, Settings},
};

pub(super) const LOG_ANALYSIS_SOURCE: &str =
    "Cloud Logging v2 sinks.list and Cloud Monitoring v3 alertPolicies.list";
const SINKS_SOURCE: &str = "Cloud Logging v2 sinks.list";
const ALERTS_SOURCE: &str = "Cloud Monitoring v3 alertPolicies.list";
const COMPUTE_SOURCE: &str = "Compute Engine instances.aggregatedList";

/// The position of this rule in [`PARAMETERS`].
pub(super) const PARAMETERS_INDEX: usize = 12;

pub const LOGGING_SINKS_AND_ALERTS: RuleIdentity = rule(
    "google-cloud.logging-sinks-and-alerts",
    "google-cloud.logging-sinks-and-alerts@1",
    &[
        "logging.sinks.list",
        "monitoring.alertPolicies.list",
        "compute.instances.list",
    ],
    "gcp-logging-sinks-and-alerts",
    "Server event logs reach a central log store or trigger log-based alerts",
    "While Compute Engine VMs run, an enabled Cloud Logging sink routes Linux syslog and Windows System and Security event logs to a destination the operator approved as central, or every log-based Cloud Monitoring alert policy the operator requires is enabled and notifies at least one channel.",
);

pub const CATALOG_LOGGING_SINKS_AND_ALERTS: CatalogRule = CatalogRule {
    rule: LOGGING_SINKS_AND_ALERTS,
    resource_scope: "Cloud Logging sinks of each Google Cloud project and of its folders and organization (sinks that include children), the project's Cloud Monitoring alert policies, and its running Compute Engine VMs.",
    how_to_fix: "Route server logs (syslog and Windows event logs from the Ops Agent) to your central log bucket or SIEM with an enabled sink whose filter and exclusions keep them, and name that destination on this test's Settings page; or create enabled log-based alert policies with notification channels and name them there.",
    versions: &[RuleVersion {
        version: LOGGING_SINKS_AND_ALERTS.version,
        checks: "Lists Cloud Logging sinks on the project and, in organization scope, on its folders and organization (aggregated sinks with includeChildren), evaluates each approved sink's state, filter, and active exclusions against Linux syslog and Windows System and Security event logs from Compute Engine, lists Cloud Monitoring alert policies and checks each required one is enabled, log-based (a log-match condition or a logging.googleapis.com metric), and has a notification channel, and counts running VMs (ISM-1906, ISM-1907).",
        passes_when: "An enabled sink to an approved destination routes all three server log types, or every required alert policy is enabled, log-based, and notifies a channel. Not applicable when the project runs no Compute Engine VM (earlier releases recorded this as a pass).",
        fails_when: "Every configured path fails while VMs run: no enabled approved sink routes server logs (disabled, filtered out, or excluded), a required alert policy is missing, disabled, not log-based, or has no notification channel, or both settings are confirmed none.",
        insufficient_when: "Neither setting is set, a sink filter or exclusion cannot be evaluated, an alert policy's enabled state is not reported, Cloud Logging, Cloud Monitoring, or Compute Engine is unreadable or the listing is incomplete, or one path fails while the other is unset. A VM whose status Google does not state counts as running.",
        ..RuleVersion::BASE
    }],
};

pub const SIEM_SINK_DESTINATIONS: Parameter = Parameter {
    key: "siem_sink_destinations",
    label: "Central log sink destinations",
    description: "Cloud Logging sink destinations that feed your central log store or SIEM, exactly as the sink shows them (for example pubsub.googleapis.com/projects/sec/topics/siem or logging.googleapis.com/projects/sec/locations/global/buckets/central). Confirm none to rely on alert policies alone.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_sink_destination,
    name_hint: "logging.googleapis.com/..., pubsub.googleapis.com/..., bigquery.googleapis.com/..., or storage.googleapis.com/... (no spaces, up to 2048 characters)",
    ignore_case: false,
};

pub const LOG_ALERT_POLICIES: Parameter = Parameter {
    key: "log_alert_policies",
    label: "Required log-based alert policies",
    description: "Cloud Monitoring alert policies, by display name or projects/<project>/alertPolicies/<id>, that must be enabled, log-based, and notify a channel. Confirm none to rely on central log sinks alone.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_alert_policy_name,
    name_hint: "alert policy display name or projects/<project>/alertPolicies/<id> (1 to 512 characters)",
    ignore_case: false,
};

/// The Cloud Logging sink destination services:
/// https://cloud.google.com/logging/docs/export/configure_export_v2#dest-path
const SINK_DESTINATION_SERVICES: &[&str] = &[
    "logging.googleapis.com/",
    "pubsub.googleapis.com/",
    "bigquery.googleapis.com/",
    "storage.googleapis.com/",
];

fn valid_sink_destination(value: &str) -> bool {
    (1..=2048).contains(&value.len())
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        && SINK_DESTINATION_SERVICES
            .iter()
            .any(|service| value.len() > service.len() && value.starts_with(service))
}

/// Cloud Monitoring limits an alert policy's display name to 512 Unicode characters:
/// https://cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.alertPolicies
fn valid_alert_policy_name(value: &str) -> bool {
    (1..=512).contains(&value.chars().count())
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

/// The server event logs a central sink must route: Ops Agent Linux syslog and the Windows
/// System and Security channels.
const SERVER_LOG_PROBES: &[LogProbe] = &[
    LogProbe {
        log_id: "syslog",
        log_name_suffix: "syslog",
        resource_type: "gce_instance",
        channel: None,
        severity_level: 200,
    },
    LogProbe {
        log_id: "windows_event_log",
        log_name_suffix: "windows_event_log",
        resource_type: "gce_instance",
        channel: Some("System"),
        severity_level: 200,
    },
    LogProbe {
        log_id: "windows_event_log",
        log_name_suffix: "windows_event_log",
        resource_type: "gce_instance",
        channel: Some("Security"),
        severity_level: 200,
    },
];

/// What one sink to an approved destination does with server logs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SinkState {
    Routes,
    Disabled,
    FiltersOut,
    Undecidable,
}

/// What one required alert policy looks like.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AlertState {
    Ready,
    Missing,
    Disabled,
    NotLogBased,
    NoChannel,
    StateUnknown,
}

/// How many sinks to an approved destination are in each state. Counts, not a list, so the
/// record stays small however many sinks the project and its ancestors hold.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovedSinks {
    routes: usize,
    disabled: usize,
    filters_out: usize,
    undecidable: usize,
}

impl ApprovedSinks {
    fn add(&mut self, state: SinkState) {
        let count = match state {
            SinkState::Routes => &mut self.routes,
            SinkState::Disabled => &mut self.disabled,
            SinkState::FiltersOut => &mut self.filters_out,
            SinkState::Undecidable => &mut self.undecidable,
        };
        *count += 1;
    }

    fn total(self) -> usize {
        self.routes + self.disabled + self.filters_out + self.undecidable
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequiredAlert {
    name: String,
    state: AlertState,
}

/// What offline replay needs to reach the same outcome under the recorded settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LogAnalysisInputs {
    running_vms: usize,
    vms_read: bool,
    /// A complete Compute Engine listing found no running VM, so the test does not apply. Left out
    /// when false, so records written before this field replay unchanged (they passed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_vms: bool,
    sinks_read: bool,
    #[serde(default)]
    approved_sinks: ApprovedSinks,
    alerts_read: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_alerts: Vec<RequiredAlert>,
}

impl LogAnalysisInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let sinks_configured = settings
            .names(SIEM_SINK_DESTINATIONS.key)
            .is_some_and(|names| !names.is_empty());
        let required = settings.names(LOG_ALERT_POLICIES.key).unwrap_or_default();
        let recorded: Vec<&str> = self
            .required_alerts
            .iter()
            .map(|alert| alert.name.as_str())
            .collect();
        (self.vms_read || self.running_vms == 0)
            && (!self.no_vms || (self.vms_read && self.running_vms == 0))
            && (sinks_configured || self.approved_sinks.total() == 0)
            && recorded == required.iter().map(String::as_str).collect::<Vec<_>>()
    }
}

/// Where one of the two paths stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Unset,
    ConfirmedNone,
    Passes,
    Fails,
    Undecided,
}

fn sink_path(inputs: &LogAnalysisInputs, settings: &Settings) -> Path {
    match settings.names(SIEM_SINK_DESTINATIONS.key) {
        None => Path::Unset,
        Some(names) if names.is_empty() => Path::ConfirmedNone,
        Some(_) => {
            let sinks = inputs.approved_sinks;
            if sinks.routes > 0 {
                Path::Passes
            } else if sinks.undecidable > 0 || !inputs.sinks_read {
                Path::Undecided
            } else {
                Path::Fails
            }
        }
    }
}

fn alert_path(inputs: &LogAnalysisInputs, settings: &Settings) -> Path {
    match settings.names(LOG_ALERT_POLICIES.key) {
        None => Path::Unset,
        Some(names) if names.is_empty() => Path::ConfirmedNone,
        Some(_) => {
            let states = || inputs.required_alerts.iter().map(|alert| alert.state);
            let definite_failure = states().any(|state| {
                matches!(
                    state,
                    AlertState::Disabled | AlertState::NotLogBased | AlertState::NoChannel
                ) || (state == AlertState::Missing && inputs.alerts_read)
            });
            if definite_failure {
                Path::Fails
            } else if states().all(|state| state == AlertState::Ready) {
                Path::Passes
            } else {
                Path::Undecided
            }
        }
    }
}

fn log_analysis_outcome(inputs: &LogAnalysisInputs, settings: &Settings) -> Outcome {
    if inputs.no_vms {
        return Outcome::NotApplicable;
    }
    if inputs.vms_read && inputs.running_vms == 0 {
        return Outcome::Passed;
    }
    let paths = [sink_path(inputs, settings), alert_path(inputs, settings)];
    if paths.contains(&Path::Passes) {
        Outcome::Passed
    } else if paths
        .iter()
        .all(|path| matches!(path, Path::Fails | Path::ConfirmedNone))
        && inputs.vms_read
    {
        Outcome::Failed
    } else {
        Outcome::InsufficientEvidence
    }
}

pub(super) fn judge_logging_sinks_and_alerts(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<LogAnalysisInputs>(judged, PARAMETERS[PARAMETERS_INDEX].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(&judged.settings)
            .then(|| log_analysis_outcome(&inputs, &judged.settings)),
    }
}

fn sink_state(sink: &Value, project_id: &str) -> SinkState {
    if sink["disabled"] == Value::Bool(true) {
        return SinkState::Disabled;
    }
    let inclusion = parse_sink_inclusion(sink);
    let exclusions = parse_active_sink_exclusions(sink);
    let routes = SERVER_LOG_PROBES.iter().fold(Tri::True, |all, probe| {
        let included = inclusion.eval(probe, project_id);
        let excluded = exclusions
            .iter()
            .fold(Tri::False, |any, exclusion: &ParsedSinkFilter| {
                any.or(exclusion.eval(probe, project_id))
            });
        all.and(included.and(excluded.not()))
    });
    match routes {
        Tri::True => SinkState::Routes,
        Tri::False => SinkState::FiltersOut,
        Tri::Unknown => SinkState::Undecidable,
    }
}

/// Whether a condition reads Cloud Logging: a log-match condition, or a metric condition over a
/// `logging.googleapis.com` (log-based) metric.
fn is_log_based(policy: &Value) -> bool {
    policy["conditions"].as_array().is_some_and(|conditions| {
        conditions.iter().any(|condition| {
            condition["conditionMatchedLog"].is_object()
                || [
                    &condition["conditionThreshold"]["filter"],
                    &condition["conditionAbsent"]["filter"],
                    &condition["conditionMonitoringQueryLanguage"]["query"],
                    &condition["conditionPrometheusQueryLanguage"]["query"],
                    &condition["conditionSql"]["query"],
                ]
                .iter()
                .any(|text| {
                    text.as_str()
                        .is_some_and(|text| text.contains("logging.googleapis.com"))
                })
        })
    })
}

fn alert_state(policy: &Value) -> AlertState {
    match policy["enabled"] {
        Value::Bool(false) => AlertState::Disabled,
        Value::Bool(true) if !is_log_based(policy) => AlertState::NotLogBased,
        Value::Bool(true)
            if !policy["notificationChannels"]
                .as_array()
                .is_some_and(|channels| {
                    channels
                        .iter()
                        .any(|channel| channel.as_str().is_some_and(|c| !c.trim().is_empty()))
                }) =>
        {
            AlertState::NoChannel
        }
        Value::Bool(true) => AlertState::Ready,
        // Google says not to assume a state that a read did not report.
        _ => AlertState::StateUnknown,
    }
}

fn find_alert<'a>(snapshot: &'a Snapshot, name: &str) -> Option<&'a Value> {
    listed(&snapshot.alert_policies).find(|policy| {
        policy["displayName"].as_str() == Some(name)
            || policy["name"]
                .as_str()
                .is_some_and(|resource| resource.eq_ignore_ascii_case(name))
    })
}

pub(super) fn logging_sinks_and_alerts(snapshot: &Snapshot, settings: &Settings) -> RuleEvaluation {
    let project_id = snapshot.project.id.as_str();
    let destinations = settings.names(SIEM_SINK_DESTINATIONS.key);
    let required_alerts = settings.names(LOG_ALERT_POLICIES.key);
    let sinks_configured = destinations.as_ref().is_some_and(|names| !names.is_empty());
    let alerts_configured = required_alerts
        .as_ref()
        .is_some_and(|names| !names.is_empty());

    let mut sink_gaps: Vec<SourceError> = snapshot.logging_sinks.gaps.clone();
    push_unique_gaps(&mut sink_gaps, &snapshot.ancestor_sinks.gaps);
    let alert_gaps = snapshot.alert_policies.gaps.clone();
    let compute_gaps = snapshot.compute_instances.gaps.clone();

    let mut facts = Vec::new();
    let vms = running_vms(snapshot);
    let vms_read = compute_gaps.is_empty();
    if vms.is_empty() {
        if vms_read {
            facts.push(Fact {
                key: "no-running-vms".to_owned(),
                label: "No running VMs",
                detail: "The project runs no Compute Engine VM, so no server event logs need central analysis and this test does not apply.".to_owned(),
                source: COMPUTE_SOURCE,
            });
        }
    } else {
        let internet_facing = vms.iter().filter(|vm| vm_is_internet_facing(vm)).count();
        facts.push(Fact {
            key: "running-vms".to_owned(),
            label: "Running VMs",
            detail: format!(
                "{} running Compute Engine VMs: {internet_facing} internet-facing (ISM-1906), {} internal (ISM-1907).",
                vms.len(),
                vms.len() - internet_facing
            ),
            source: COMPUTE_SOURCE,
        });
    }

    // Sinks to an approved destination: the project's own, and aggregated sinks above it.
    let mut approved_sinks = ApprovedSinks::default();
    if let Some(destinations) = destinations.as_ref().filter(|names| !names.is_empty()) {
        let project_sinks = listed(&snapshot.logging_sinks).filter(|sink| !is_required_sink(sink));
        let aggregated = listed(&snapshot.ancestor_sinks)
            .filter(|sink| sink["includeChildren"] == Value::Bool(true));
        for (index, sink) in project_sinks.chain(aggregated).enumerate() {
            let Some(destination) = sink["destination"]
                .as_str()
                .map(str::trim)
                .filter(|destination| destinations.iter().any(|d| d == destination))
            else {
                continue;
            };
            let state = sink_state(sink, project_id);
            let name = sink_display_name(sink);
            let (label, detail) = match state {
                SinkState::Routes => (
                    "Central log sink",
                    format!("{name} routes server event logs to {destination}."),
                ),
                SinkState::Disabled => (
                    "Central log sink disabled",
                    format!("{name} to {destination} is disabled."),
                ),
                SinkState::FiltersOut => (
                    "Central log sink drops server logs",
                    format!(
                        "{name} to {destination} has a filter or exclusion that drops Linux syslog or Windows System or Security event logs."
                    ),
                ),
                SinkState::Undecidable => (
                    "Log sink filter could not be evaluated",
                    format!(
                        "The filter or exclusions of {name} to {destination} could not be evaluated for server event logs."
                    ),
                ),
            };
            facts.push(Fact {
                key: format!("approved-sink-{index}"),
                label,
                detail,
                source: SINKS_SOURCE,
            });
            approved_sinks.add(state);
        }
        if approved_sinks.total() == 0 && sink_gaps.is_empty() {
            facts.push(Fact {
                key: "no-central-sink".to_owned(),
                label: "No central log sink",
                detail: "No sink on the project, its folders, or its organization (with includeChildren) sends logs to an approved central destination.".to_owned(),
                source: SINKS_SOURCE,
            });
        }
    }

    let mut resources = super::Resources::default();
    if sinks_configured {
        resources.unknown();
    }
    let mut required = Vec::new();
    if let Some(names) = required_alerts.as_ref().filter(|names| !names.is_empty()) {
        for (index, name) in names.iter().enumerate() {
            let policy = find_alert(snapshot, name);
            let state = policy.map_or(AlertState::Missing, alert_state);
            match state {
                AlertState::Ready => {}
                AlertState::Missing | AlertState::StateUnknown => resources.unknown(),
                _ => resources.nested(
                    &snapshot.project,
                    &["alertPolicies"],
                    policy.and_then(|p| p["name"].as_str()),
                ),
            }
            let (label, detail) = match state {
                AlertState::Ready => (
                    "Log alert policy",
                    format!("{name} is enabled, log-based, and notifies a channel."),
                ),
                AlertState::Missing if alert_gaps.is_empty() => (
                    "Log alert policy missing",
                    format!("The project has no alert policy named {name}."),
                ),
                AlertState::Missing => (
                    "Log alert policy not read",
                    format!(
                        "{name} was not found, and the alert policy list was not read in full."
                    ),
                ),
                AlertState::Disabled => {
                    ("Log alert policy disabled", format!("{name} is disabled."))
                }
                AlertState::NotLogBased => (
                    "Alert policy not log-based",
                    format!(
                        "{name} has no log-match condition and no condition on a logging.googleapis.com metric."
                    ),
                ),
                AlertState::NoChannel => (
                    "Log alert policy notifies no one",
                    format!("{name} has no notification channel."),
                ),
                AlertState::StateUnknown => (
                    "Log alert policy state unknown",
                    format!("Cloud Monitoring did not report whether {name} is enabled."),
                ),
            };
            facts.push(Fact {
                key: format!("required-alert-{index}"),
                label,
                detail,
                source: ALERTS_SOURCE,
            });
            required.push(RequiredAlert {
                name: name.clone(),
                state,
            });
        }
    }

    let inputs = LogAnalysisInputs {
        running_vms: vms.len(),
        vms_read,
        no_vms: vms_read && vms.is_empty(),
        sinks_read: sink_gaps.is_empty(),
        approved_sinks,
        alerts_read: alert_gaps.is_empty(),
        required_alerts: required,
    };
    let outcome = log_analysis_outcome(&inputs, settings);
    let decided = matches!(outcome, Outcome::Passed | Outcome::NotApplicable);

    // A pass rests on a sink or alert policy that was read and stands whatever an unread page
    // holds, so gaps count toward coverage only when the rule does not pass: then every
    // configured path and the VM list.
    let mut gaps = Vec::new();
    let mut blocking = Vec::new();
    let sink_counts = !decided && sinks_configured;
    let alerts_count = !decided && alerts_configured;
    if sink_counts {
        push_unique_gaps(&mut gaps, &sink_gaps);
        facts.extend(prefixed(gap_facts(SINKS_SOURCE, &sink_gaps), "sinks"));
    }
    if alerts_count {
        push_unique_gaps(&mut gaps, &alert_gaps);
        facts.extend(prefixed(gap_facts(ALERTS_SOURCE, &alert_gaps), "alerts"));
    }
    if !decided && !vms_read {
        push_unique_gaps(&mut gaps, &compute_gaps);
        facts.extend(prefixed(
            gap_facts(COMPUTE_SOURCE, &compute_gaps),
            "compute",
        ));
    }
    if !decided {
        for (parameter, value) in [
            (&SIEM_SINK_DESTINATIONS, &destinations),
            (&LOG_ALERT_POLICIES, &required_alerts),
        ] {
            if value.is_none() {
                blocking.push(parameter.key);
                facts.push(Fact {
                    key: format!("missing-{}", parameter.key),
                    label: "Log analysis setting unset",
                    detail: test_settings::missing_setting_detail(parameter),
                    source: LOG_ANALYSIS_SOURCE,
                });
            }
        }
        if destinations.as_ref().is_some_and(Vec::is_empty)
            && required_alerts.as_ref().is_some_and(Vec::is_empty)
        {
            facts.push(Fact {
                key: "no-log-analysis".to_owned(),
                label: "No log analysis declared",
                detail: "Both settings are confirmed none: no central log sink and no required log-based alert policy.".to_owned(),
                source: LOG_ANALYSIS_SOURCE,
            });
        }
    }
    let observed_any = !snapshot.logging_sinks.items.is_empty()
        || !snapshot.alert_policies.items.is_empty()
        || !snapshot.compute_instances.items.is_empty();
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        blocking,
        observed_any,
    )
}

/// Keys gap rows by the listing they belong to, so rows of several listings stay distinct.
fn prefixed(facts: Vec<Fact>, prefix: &str) -> impl Iterator<Item = Fact> + '_ {
    facts.into_iter().map(move |fact| Fact {
        key: format!("{prefix}-{}", fact.key),
        ..fact
    })
}

#[cfg(test)]
mod tests;
