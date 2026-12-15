//! Pass, fail and insufficient evidence for `google-cloud.logging-sinks-and-alerts` on
//! hand-written Cloud Logging, Cloud Monitoring and Compute Engine responses, and offline replay
//! of every outcome.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use super::{
    LOG_ALERT_POLICIES, LOGGING_SINKS_AND_ALERTS, SIEM_SINK_DESTINATIONS, valid_alert_policy_name,
    valid_sink_destination,
};
use crate::{
    connector_contract::{CheckResult, CoverageState, Outcome, portable},
    google_cloud::{
        Parameters,
        collect::{Project, Snapshot},
        essential_eight::{EssentialEightSettings, JUDGES},
        rules::{RULES, results_with_settings},
        source::{Listing, SourceError},
    },
};

const PROJECT: &str = "northwind-prod-421";
const SIEM: &str = "pubsub.googleapis.com/projects/northwind-sec/topics/siem";
const BUCKET: &str =
    "logging.googleapis.com/projects/northwind-sec/locations/global/buckets/central";
const ALERT: &str = "Suspicious sudo";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn listing(items: Vec<Value>) -> Listing {
    Listing {
        items,
        ..Listing::default()
    }
}

fn snapshot(sinks: Vec<Value>, alerts: Vec<Value>, vms: usize) -> Snapshot {
    let mut snapshot = Snapshot::empty(Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: Some("415104041262".to_owned()),
        ancestors: None,
    });
    snapshot.logging_sinks = listing(sinks);
    snapshot.alert_policies = listing(alerts);
    snapshot.compute_instances = listing(
        (0..vms)
            .map(|i| {
                json!({
                    "name": format!("web-{i}"),
                    "status": "RUNNING",
                    "networkInterfaces": [{ "accessConfigs": [{ "natIP": "203.0.113.10" }] }]
                })
            })
            .collect(),
    );
    snapshot
}

fn sink(name: &str, destination: &str) -> Value {
    json!({
        "name": format!("projects/{PROJECT}/sinks/{name}"),
        "destination": destination,
        "filter": "resource.type=\"gce_instance\""
    })
}

fn alert(name: &str) -> Value {
    json!({
        "name": format!("projects/{PROJECT}/alertPolicies/123"),
        "displayName": name,
        "enabled": true,
        "conditions": [{ "conditionMatchedLog": { "filter": "logName:\"syslog\" AND textPayload:\"sudo\"" } }],
        "notificationChannels": [format!("projects/{PROJECT}/notificationChannels/9")]
    })
}

fn run(snapshot: &Snapshot, settings: &EssentialEightSettings) -> CheckResult {
    results_with_settings(
        snapshot,
        &Parameters::default(),
        settings,
        now() - Duration::minutes(2),
        now(),
    )
    .into_iter()
    .find(|result| result.collection().rule.id == LOGGING_SINKS_AND_ALERTS.id)
    .expect("the log analysis rule must produce a result")
}

fn assert_replays(result: &CheckResult) {
    assert!(portable::fits("northwind", result));
    let bundle = portable::export("northwind", result).expect("bundle must export");
    let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    portable::verify_judged(bytes.as_slice(), &digest, RULES.iter().copied(), &JUDGES)
        .unwrap_or_else(|err| panic!("log analysis bundle failed replay: {err}"));
}

fn labels(result: &CheckResult) -> Vec<&str> {
    result
        .observations()
        .iter()
        .map(|observation| observation.label.as_str())
        .collect()
}

fn sinks_only() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_siem_sink_destinations(&[SIEM])
        .with_log_alert_policies(&[])
}

fn alerts_only() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_siem_sink_destinations(&[])
        .with_log_alert_policies(&[ALERT])
}

#[test]
fn a_project_or_aggregated_sink_to_the_siem_passes() {
    let result = run(
        &snapshot(vec![sink("siem", SIEM)], Vec::new(), 2),
        &sinks_only(),
    );
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert!(labels(&result).contains(&"Central log sink"));
    assert_replays(&result);

    // An organization sink with includeChildren counts; one without does not.
    let mut org = snapshot(Vec::new(), Vec::new(), 2);
    let mut aggregated = sink("org-siem", SIEM);
    aggregated["filter"] = json!("");
    aggregated["includeChildren"] = json!(true);
    org.ancestor_sinks = listing(vec![aggregated.clone()]);
    assert_eq!(run(&org, &sinks_only()).outcome(), Outcome::Passed);
    aggregated["includeChildren"] = json!(false);
    org.ancestor_sinks = listing(vec![aggregated]);
    let result = run(&org, &sinks_only());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"No central log sink"));
    assert_replays(&result);
}

#[test]
fn a_central_bucket_and_a_log_alert_with_a_channel_pass() {
    let settings = EssentialEightSettings::defaults()
        .with_siem_sink_destinations(&[BUCKET])
        .with_log_alert_policies(&[ALERT]);
    let result = run(
        &snapshot(vec![sink("central", BUCKET)], vec![alert(ALERT)], 1),
        &settings,
    );
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert_replays(&result);

    let alert_only = run(&snapshot(Vec::new(), vec![alert(ALERT)], 1), &alerts_only());
    assert_eq!(alert_only.outcome(), Outcome::Passed);
    assert!(labels(&alert_only).contains(&"Log alert policy"));
    assert_replays(&alert_only);

    // A condition on a log-based metric counts as log-based.
    let mut metric = alert(ALERT);
    metric["conditions"] = json!([{ "conditionThreshold": {
        "filter": "metric.type=\"logging.googleapis.com/user/sudo_count\" AND resource.type=\"gce_instance\""
    } }]);
    assert_eq!(
        run(&snapshot(Vec::new(), vec![metric], 1), &alerts_only()).outcome(),
        Outcome::Passed
    );
}

#[test]
fn a_disabled_or_filtering_sink_fails() {
    let mut disabled = sink("siem", SIEM);
    disabled["disabled"] = json!(true);
    let result = run(&snapshot(vec![disabled], Vec::new(), 1), &sinks_only());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Central log sink disabled"));
    assert_replays(&result);

    let mut excluding = sink("siem", SIEM);
    excluding["exclusions"] =
        json!([{ "name": "no-windows", "filter": "logName:\"windows_event_log\"" }]);
    let result = run(&snapshot(vec![excluding], Vec::new(), 1), &sinks_only());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Central log sink drops server logs"));
    assert_replays(&result);

    // A sink to a destination nobody approved proves nothing.
    let result = run(
        &snapshot(
            vec![sink("other", "storage.googleapis.com/archive")],
            Vec::new(),
            1,
        ),
        &sinks_only(),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
}

#[test]
fn a_disabled_silent_or_missing_alert_fails_without_a_siem() {
    let mut disabled = alert(ALERT);
    disabled["enabled"] = json!(false);
    let mut silent = alert(ALERT);
    silent["notificationChannels"] = json!([]);
    let mut metric = alert(ALERT);
    metric["conditions"] = json!([{ "conditionThreshold": {
        "filter": "metric.type=\"compute.googleapis.com/instance/cpu/utilization\""
    } }]);
    for (policy, label) in [
        (Some(disabled), "Log alert policy disabled"),
        (Some(silent), "Log alert policy notifies no one"),
        (Some(metric), "Alert policy not log-based"),
        (None, "Log alert policy missing"),
    ] {
        let result = run(
            &snapshot(Vec::new(), policy.into_iter().collect(), 1),
            &alerts_only(),
        );
        assert_eq!(result.outcome(), Outcome::Failed, "{label}");
        assert!(
            labels(&result).contains(&label),
            "{label}: {:?}",
            labels(&result)
        );
        assert_replays(&result);
    }

    // The same failing alert with the SIEM unset is not a failure yet.
    let mut disabled = alert(ALERT);
    disabled["enabled"] = json!(false);
    let result = run(
        &snapshot(Vec::new(), vec![disabled], 1),
        &EssentialEightSettings::defaults().with_log_alert_policies(&[ALERT]),
    );
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(result.blocking_settings(), [SIEM_SINK_DESTINATIONS.key]);
    assert_replays(&result);
}

#[test]
fn an_unreadable_monitoring_api_or_unset_settings_never_pass() {
    let mut monitoring_off = snapshot(Vec::new(), Vec::new(), 1);
    monitoring_off.alert_policies = Listing::failed(SourceError::ApiDisabled);
    let result = run(&monitoring_off, &alerts_only());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(labels(&result).contains(&"Log alert policy not read"));
    assert_ne!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_replays(&result);

    let unset = run(
        &snapshot(vec![sink("siem", SIEM)], vec![alert(ALERT)], 1),
        &EssentialEightSettings::defaults(),
    );
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset.blocking_settings(),
        [SIEM_SINK_DESTINATIONS.key, LOG_ALERT_POLICIES.key]
    );
    assert_replays(&unset);

    let none = run(
        &snapshot(Vec::new(), Vec::new(), 1),
        &EssentialEightSettings::defaults()
            .with_siem_sink_destinations(&[])
            .with_log_alert_policies(&[]),
    );
    assert_eq!(none.outcome(), Outcome::Failed);
    assert!(labels(&none).contains(&"No log analysis declared"));
    assert_replays(&none);
}

#[test]
fn incomplete_reads_and_unreadable_filters_never_pass() {
    for gap in [
        SourceError::PaginationGap,
        SourceError::PermissionDenied,
        SourceError::RateLimited,
    ] {
        // An unread page may hold the sink that routes, so a disabled one does not fail.
        let mut disabled = sink("siem", SIEM);
        disabled["disabled"] = json!(true);
        let mut partial = snapshot(vec![disabled], Vec::new(), 1);
        partial.logging_sinks.gaps.push(gap);
        let result = run(&partial, &sinks_only());
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{gap:?}");
        assert!(labels(&result).contains(&"Not read"));
        assert_replays(&result);

        // A routing sink that was read stands whatever an unread page holds.
        let mut routed = snapshot(vec![sink("siem", SIEM)], Vec::new(), 1);
        routed.ancestor_sinks.gaps.push(gap);
        let result = run(&routed, &sinks_only());
        assert_eq!(result.outcome(), Outcome::Passed, "{gap:?}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_replays(&result);
    }

    let mut odd = sink("siem", SIEM);
    odd["filter"] = json!("jsonPayload.message =~ \"(\"");
    let result = run(&snapshot(vec![odd], Vec::new(), 1), &sinks_only());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(labels(&result).contains(&"Log sink filter could not be evaluated"));
    assert_replays(&result);

    // A missing sink is not a failure while the VM list is unread.
    let mut unread_vms = snapshot(Vec::new(), Vec::new(), 0);
    unread_vms.compute_instances = Listing::failed(SourceError::ApiDisabled);
    let result = run(&unread_vms, &sinks_only());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_replays(&result);
}

#[test]
fn no_running_vm_passes_whatever_the_settings() {
    let result = run(
        &snapshot(Vec::new(), Vec::new(), 0),
        &EssentialEightSettings::defaults(),
    );
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert!(labels(&result).contains(&"No running VMs"));
    assert_replays(&result);
}

#[test]
fn settings_accept_sink_destinations_and_alert_names() {
    for valid in [
        SIEM,
        BUCKET,
        "bigquery.googleapis.com/projects/p/datasets/logs",
    ] {
        assert!(valid_sink_destination(valid), "{valid}");
    }
    for invalid in [
        "",
        "pubsub.googleapis.com/",
        "https://siem.example",
        "pubsub.googleapis.com/a b",
    ] {
        assert!(!valid_sink_destination(invalid), "{invalid}");
    }
    assert!(valid_alert_policy_name(ALERT));
    assert!(valid_alert_policy_name("projects/p/alertPolicies/123"));
    assert!(!valid_alert_policy_name(" padded"));
    assert!(!valid_alert_policy_name(&"x".repeat(513)));
}
