//! Unit tests for Snyk compliance rules, operator settings, vulnerability feed extraction,
//! offline receipt and portable bundle replay, tamper detection, large-fleet trimming, and secret
//! hygiene.

use std::time::Duration;

use tokio::time::Instant;

use super::{
    Config, collect_with_settings,
    model::Region,
    routes::{CREDENTIAL_SOURCE_HINT, PERMISSION_PURPOSES},
    rules::{
        CATALOG, CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_REPOSITORIES, MONITORED_PARAMETERS,
        MONITORED_RULE, PARAMETER_INPUTS, PARAMETERS, RULES, RuleSettings, SCAN_WINDOW_DAYS,
        SLA_PARAMETERS, SLA_RULE, monitored_result, sla_result, vulnerability_feed_findings,
    },
    test_support::{API_TOKEN, FakeSnyk, UNKNOWN_SECRET_SENTINEL, token_file},
};
use crate::{
    connector_contract::{portable, untested::passes_once_stopped},
    test_settings::{Settings, Value},
};

fn default_test_deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn configured_settings(
    scan_window_days: Option<u16>,
    critical_days: Option<u16>,
    high_days: Option<u16>,
    in_scope_override: Option<Vec<&str>>,
) -> RuleSettings {
    let mut monitored = Settings::defaults(MONITORED_PARAMETERS.parameters);
    let mut sla = Settings::defaults(SLA_PARAMETERS.parameters);
    if let Some(days) = scan_window_days {
        monitored = monitored.with_for(
            MONITORED_PARAMETERS.parameters,
            SCAN_WINDOW_DAYS.key,
            Value::Days { days },
        );
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            SCAN_WINDOW_DAYS.key,
            Value::Days { days },
        );
    }
    if let Some(days) = critical_days {
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            CRITICAL_DAYS.key,
            Value::Days { days },
        );
    }
    if let Some(days) = high_days {
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            HIGH_DAYS.key,
            Value::Days { days },
        );
    }
    if let Some(repos) = in_scope_override {
        let names: Vec<String> = repos.into_iter().map(str::to_owned).collect();
        monitored = monitored.with_for(
            MONITORED_PARAMETERS.parameters,
            IN_SCOPE_REPOSITORIES.key,
            Value::Names {
                names: names.clone(),
            },
        );
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            IN_SCOPE_REPOSITORIES.key,
            Value::Names { names },
        );
    }
    RuleSettings { monitored, sla }
}

#[tokio::test]
async fn zero_secret_leakage_and_catalog_hygiene() {
    let fake = FakeSnyk::start().await;
    fake.critical_and_high_past_deadline();
    let (_dir, path) = token_file();
    let path_str = path.display().to_string();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;

    let projects = monitored_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    assert_eq!(projects.failing_resources().len(), 1);
    assert_eq!(
        projects.failing_resources()[0].id,
        format!("project/{}", super::test_support::PROJECT_INACTIVE_ID)
    );

    let mut inputs = collected.receipt.inputs.clone();
    inputs
        .targets
        .retain(|target| target.id != super::test_support::TARGET_INACTIVE_ID);
    let issues = |inputs: &super::model::Inputs| {
        sla_result(
            "northwind",
            inputs,
            &super::rules::assess_sla(inputs),
            &collected.sla_settings,
            collected.started_at,
        )
    };
    // An open issue with a severity this code does not know keeps the SLA from passing.
    let mut unknown = inputs.clone();
    unknown
        .issues
        .retain(|issue| issue.effective_severity_level == "info");
    assert!(!unknown.issues.is_empty());
    unknown.issues[0].effective_severity_level = "severe".to_owned();
    assert!(!super::rules::scan_complete_for_feed(&unknown, None));
    assert_eq!(
        issues(&unknown).outcome(),
        crate::connector_contract::Outcome::InsufficientEvidence
    );

    // Neither does an active project whose repository is unknown, live or replayed offline.
    let mut unplaced = unknown.clone();
    unplaced.issues.clear();
    let mut stray = unplaced
        .projects
        .iter()
        .find(|project| project.status == "active")
        .unwrap()
        .clone();
    stray.id = "stray".to_owned();
    stray.target_id = None;
    unplaced.projects.push(stray);
    let result = issues(&unplaced);
    assert_eq!(
        result.outcome(),
        crate::connector_contract::Outcome::InsufficientEvidence
    );
    assert!(
        result
            .collection()
            .coverage
            .reasons()
            .contains(&crate::connector_contract::CoverageReason::NotStated)
    );
    let replayed = portable::export("northwind", &result)
        .unwrap()
        .replay_judged(RULES.iter().copied(), &super::rules::JUDGES)
        .unwrap();
    assert_eq!(replayed.outcome, result.outcome());

    assert_eq!(
        issues(&inputs)
            .failing_resources()
            .iter()
            .map(|item| item.name.as_str())
            .collect::<Vec<_>>(),
        [
            "Critical SSRF past remediation deadline",
            "High open redirect past remediation deadline",
            "Ignored critical issue recorded in triage trail"
        ]
    );
    // Deactivating every project with an overdue issue is no proof that the issues were fixed.
    let failed = issues(&inputs);
    let mut deactivated = inputs.clone();
    let overdue: Vec<_> = failed
        .failing_resources()
        .iter()
        .map(|item| item.id.clone())
        .collect();
    for issue in &mut deactivated.issues {
        if overdue.contains(&format!("issue/{}", issue.id)) {
            issue.project_status = Some("inactive".to_owned());
        }
    }
    let stopped = passes_once_stopped(&[failed], &[issues(&deactivated)]);
    assert_eq!(stopped.len(), 1);
    // Neither is deactivating one of a repository's projects proof that its scans were current.
    let active = deactivated
        .projects
        .iter()
        .position(|project| project.status == "active")
        .unwrap();
    let mut extra = deactivated.projects[active].clone();
    extra.id = "extra".to_owned();
    extra.status = "inactive".to_owned();
    deactivated.projects.push(extra);
    let monitored = monitored_result(
        "northwind",
        &deactivated,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    assert!(
        monitored
            .passed_over()
            .unwrap()
            .contains(&"deactivated-project/extra".to_owned())
    );
    inputs
        .missing_permissions
        .push(super::model::PERM_VIEW_PROJECTS.to_owned());
    assert!(issues(&inputs).failing_resources().is_empty());

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let mon_json =
        serde_json::to_string(&portable::export("northwind", &projects).unwrap()).unwrap();
    let sla_json = serde_json::to_string(
        &portable::export(
            "northwind",
            &sla_result(
                "northwind",
                &collected.receipt.inputs,
                &collected.receipt.sla,
                &collected.sla_settings,
                collected.started_at,
            ),
        )
        .unwrap(),
    )
    .unwrap();
    let feed_debug = format!(
        "{:?}",
        vulnerability_feed_findings(&collected.receipt.inputs)
    );
    let config_debug = format!("{config:?}");

    for payload in [
        receipt_json.as_str(),
        mon_json.as_str(),
        sla_json.as_str(),
        feed_debug.as_str(),
        config_debug.as_str(),
        CREDENTIAL_SOURCE_HINT,
    ] {
        assert!(!payload.contains(API_TOKEN), "API token leaked into output");
        assert!(
            !payload.contains(UNKNOWN_SECRET_SENTINEL),
            "unknown JSON sentinel leaked into output"
        );
        assert!(
            !payload.contains(&path_str),
            "server token file path leaked into output"
        );
    }

    // Catalog hygiene: Sentence 1 of `checks` is plain English without raw API paths.
    assert_eq!(CATALOG.len(), RULES.len());
    assert_eq!(PARAMETERS.len(), 2);
    assert_eq!(PARAMETER_INPUTS.len(), 4);
    assert_eq!(CATALOG[0].rule.id, MONITORED_RULE.id);
    assert_eq!(CATALOG[1].rule.id, SLA_RULE.id);
    for entry in CATALOG {
        let first_sentence = entry.versions[0].checks.split(". ").next().unwrap_or("");
        assert!(
            !first_sentence.contains("GET /"),
            "first sentence of `checks` must stay plain English without raw API paths: {first_sentence}"
        );
    }

    // Permissions setup text names all 3 permission codes and keeps purposes plain English
    // without raw HTTP verbs/paths, environment variables, or server-file references.
    let combined_purposes: String = PERMISSION_PURPOSES
        .iter()
        .map(|(perm, purpose)| format!("{perm}: {purpose}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(combined_purposes.contains("org.read"));
    assert!(combined_purposes.contains("org.project.read"));
    assert!(combined_purposes.contains("org.project.snapshot.read"));
    for (_, purpose) in PERMISSION_PURPOSES {
        assert!(
            !purpose.contains("GET /") && !purpose.contains("OPEN_COMPLIANCE_"),
            "permission purpose must stay plain English without raw REST paths or env vars: {purpose}"
        );
    }
    assert!(
        !CREDENTIAL_SOURCE_HINT.contains("OPEN_COMPLIANCE_")
            && !CREDENTIAL_SOURCE_HINT.contains("file on the server"),
        "credential source hint must not leak env var or server file phrasing: {CREDENTIAL_SOURCE_HINT}"
    );
}
