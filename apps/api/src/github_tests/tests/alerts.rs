//! The alert rules: open Dependabot, code scanning and secret scanning alerts judged against the
//! days the operator set, with pass, fail and insufficient evidence for each, the offline replay
//! of every outcome from the recorded inputs and settings, and the listings against a synthetic
//! GitHub.

use chrono::{DateTime, Duration, Utc};

use super::*;
use crate::{
    connector_contract::{CheckResult, portable},
    github_tests::{
        alerts::{self, Alert, AlertSettings, OpenAlerts},
        rules::{
            ALERT_RULES, CODE_SCANNING_CRITICAL_HIGH, DEPENDABOT_CRITICAL, DEPENDABOT_HIGH,
            DEPENDABOT_MEDIUM_LOW, SECRET_ALERTS_RESOLVED, SECRET_SCANNING_ALERTS,
            VULNERABILITY_ALERTS,
        },
    },
};

const WORKSPACE: &str = "northwind";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn alert(number: u64, kind: &str, days_open: i64) -> Alert {
    Alert {
        number,
        kind: kind.to_owned(),
        created_at: now() - Duration::days(days_open),
    }
}

/// Every feature on and every listing read in full, with these open alerts.
fn with_alerts(
    dependabot: Vec<Alert>,
    code_scanning: Vec<Alert>,
    secrets: Vec<Alert>,
) -> RepositoryFacts {
    RepositoryFacts {
        alerts: OpenAlerts {
            dependabot: Some(Ok(dependabot)),
            code_scanning: Some(Ok(code_scanning)),
            secret_scanning: Some(Ok(secrets)),
        },
        ..facts(Ok(None), Ok(Vec::new()))
    }
}

fn index(rule: &str) -> usize {
    ALERT_RULES
        .iter()
        .position(|alert| alert.id == rule)
        .unwrap()
}

fn judged(
    rule: &str,
    facts: Result<&RepositoryFacts, Gap>,
    settings: &AlertSettings,
) -> CheckResult {
    let index = index(rule);
    alerts::result(
        WORKSPACE,
        &alerts::RULES[index],
        Target {
            id: REPOSITORY.to_string(),
            name: "northwind/payments-api".to_owned(),
        },
        facts,
        &settings.0[index],
        now() - Duration::minutes(1),
        now(),
    )
}

/// The exported record of `result`, replayed offline as a reader of the file would, with the
/// shipped rules and judges.
fn replayed(result: &CheckResult) -> Outcome {
    portable::export(WORKSPACE, result)
        .unwrap()
        .replay_judged(
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )
        .unwrap()
        .outcome
}

/// The outcome of `rule`, checked to replay offline to the same outcome.
fn decided(rule: &str, facts: Result<&RepositoryFacts, Gap>, settings: &AlertSettings) -> Outcome {
    let result = judged(rule, facts, settings);
    assert_eq!(replayed(&result), result.outcome(), "{rule}");
    result.outcome()
}

fn waits_for(result: &CheckResult, label: &str) -> bool {
    result
        .observations()
        .iter()
        .any(|fact| fact.key == "setting-missing" && fact.detail.contains(label))
}

/// A rule with one setting: the severity it judges, one it does not, its setting and how its
/// facts hold the alerts.
struct Single {
    rule: &'static str,
    severity: &'static str,
    other: &'static str,
    key: &'static str,
    facts: fn(Vec<Alert>) -> RepositoryFacts,
}

fn single_setting_rules() -> [Single; 4] {
    [
        Single {
            rule: DEPENDABOT_CRITICAL.id,
            severity: "critical",
            other: "high",
            key: "critical_days",
            facts: |open| with_alerts(open, Vec::new(), Vec::new()),
        },
        Single {
            rule: DEPENDABOT_HIGH.id,
            severity: "high",
            other: "medium",
            key: "high_days",
            facts: |open| with_alerts(open, Vec::new(), Vec::new()),
        },
        Single {
            rule: CODE_SCANNING_CRITICAL_HIGH.id,
            severity: "high",
            other: "none",
            key: "critical_high_days",
            facts: |open| with_alerts(Vec::new(), open, Vec::new()),
        },
        Single {
            rule: SECRET_ALERTS_RESOLVED.id,
            severity: "github_personal_access_token",
            other: "",
            key: "resolution_days",
            facts: |open| with_alerts(Vec::new(), Vec::new(), open),
        },
    ]
}

#[test]
fn an_alert_open_longer_than_its_days_fails_and_one_within_them_passes() {
    for Single {
        rule,
        severity,
        key,
        facts,
        ..
    } in single_setting_rules()
    {
        let settings = AlertSettings::defaults().with_days(rule, key, 30);
        let within = facts(vec![alert(7, severity, 30), alert(8, severity, 2)]);
        assert_eq!(
            decided(rule, Ok(&within), &settings),
            Outcome::Passed,
            "{rule}"
        );
        let late = facts(vec![alert(7, severity, 31), alert(8, severity, 2)]);
        assert_eq!(
            decided(rule, Ok(&late), &settings),
            Outcome::Failed,
            "{rule}"
        );
        // The record names the setting it judged with.
        let result = judged(rule, Ok(&late), &settings);
        assert_eq!(result.settings().len(), 1, "{rule}");
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == format!("setting-{key}")
                    && fact.detail.starts_with("30 days")),
            "{rule}"
        );
    }
    // Code scanning judges the rule's security severity: critical counts, a rule without one does not.
    let rule = CODE_SCANNING_CRITICAL_HIGH.id;
    let settings = AlertSettings::defaults().with_days(rule, "critical_high_days", 30);
    let critical = with_alerts(Vec::new(), vec![alert(3, "critical", 90)], Vec::new());
    assert_eq!(decided(rule, Ok(&critical), &settings), Outcome::Failed);
    let other = with_alerts(
        Vec::new(),
        vec![alert(3, "none", 90), alert(4, "medium", 90)],
        Vec::new(),
    );
    assert_eq!(decided(rule, Ok(&other), &settings), Outcome::Passed);
}

#[test]
fn open_alerts_wait_for_unset_days_and_none_open_passes_without_them() {
    let unset = AlertSettings::defaults();
    for Single {
        rule,
        severity,
        other,
        key,
        facts,
    } in single_setting_rules()
    {
        let open = facts(vec![alert(7, severity, 400)]);
        let result = judged(rule, Ok(&open), &unset);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{rule}");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence, "{rule}");
        let label = alerts::PARAMETERS[index(rule)].parameters[0].label;
        assert!(waits_for(&result, label), "{rule}");
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == format!("setting-{key}") && fact.detail == "not set"),
            "{rule}"
        );
        // No open alert of the judged severity passes while the days are unset.
        let none = facts(Vec::new());
        assert_eq!(decided(rule, Ok(&none), &unset), Outcome::Passed, "{rule}");
        if !other.is_empty() {
            let elsewhere = facts(vec![alert(9, other, 400)]);
            assert_eq!(
                decided(rule, Ok(&elsewhere), &unset),
                Outcome::Passed,
                "{rule}"
            );
        }
    }
}

#[test]
fn medium_and_low_alerts_are_each_judged_with_the_days_for_their_severity() {
    let rule = DEPENDABOT_MEDIUM_LOW.id;
    let both = AlertSettings::defaults()
        .with_days(rule, "medium_days", 60)
        .with_days(rule, "low_days", 90);
    let open = |alerts| with_alerts(alerts, Vec::new(), Vec::new());
    // A medium alert 70 days old is late; a low alert 70 days old is not.
    assert_eq!(
        decided(rule, Ok(&open(vec![alert(1, "medium", 70)])), &both),
        Outcome::Failed
    );
    assert_eq!(
        decided(rule, Ok(&open(vec![alert(2, "low", 70)])), &both),
        Outcome::Passed
    );
    assert_eq!(
        decided(
            rule,
            Ok(&open(vec![alert(2, "low", 91), alert(1, "medium", 10)])),
            &both
        ),
        Outcome::Failed
    );
    // Critical and high alerts belong to their own tests.
    assert_eq!(
        decided(
            rule,
            Ok(&open(vec![alert(3, "critical", 900)])),
            &AlertSettings::defaults()
        ),
        Outcome::Passed
    );
    // Only the medium days set: a low alert waits for the low days, a late medium alert fails.
    let medium_only = AlertSettings::defaults().with_days(rule, "medium_days", 60);
    let low = judged(rule, Ok(&open(vec![alert(2, "low", 5)])), &medium_only);
    assert_eq!(low.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&low), Outcome::InsufficientEvidence);
    assert!(waits_for(&low, "Days to fix a low alert"));
    assert!(!waits_for(&low, "Days to fix a medium alert"));
    assert_eq!(
        decided(
            rule,
            Ok(&open(vec![alert(2, "low", 5), alert(1, "medium", 61)])),
            &medium_only
        ),
        Outcome::Failed
    );
    assert_eq!(
        judged(rule, Ok(&open(Vec::new())), &AlertSettings::defaults())
            .settings()
            .len(),
        2
    );
}

#[test]
fn a_feature_that_is_off_never_passes_on_an_empty_list() {
    let every = |settings: AlertSettings| {
        settings
            .with_days(DEPENDABOT_CRITICAL.id, "critical_days", 30)
            .with_days(DEPENDABOT_HIGH.id, "high_days", 30)
            .with_days(DEPENDABOT_MEDIUM_LOW.id, "medium_days", 30)
            .with_days(DEPENDABOT_MEDIUM_LOW.id, "low_days", 30)
            .with_days(CODE_SCANNING_CRITICAL_HIGH.id, "critical_high_days", 30)
            .with_days(SECRET_ALERTS_RESOLVED.id, "resolution_days", 30)
    };
    for settings in [AlertSettings::defaults(), every(AlertSettings::defaults())] {
        // Dependabot alerts off: the listing is not read, and nothing passes.
        let off = RepositoryFacts {
            dependabot_alerts: Ok(false),
            alerts: OpenAlerts {
                dependabot: None,
                ..with_alerts(Vec::new(), Vec::new(), Vec::new()).alerts
            },
            ..with_alerts(Vec::new(), Vec::new(), Vec::new())
        };
        for rule in [
            DEPENDABOT_CRITICAL.id,
            DEPENDABOT_HIGH.id,
            DEPENDABOT_MEDIUM_LOW.id,
        ] {
            assert_eq!(
                decided(rule, Ok(&off), &settings),
                Outcome::InsufficientEvidence,
                "{rule}"
            );
        }
        // Code scanning not set up: neither default setup nor any analysis.
        let off = RepositoryFacts {
            code_scanning: CodeScanning {
                default_setup: Ok(false),
                analyses: Some(Ok(false)),
            },
            alerts: OpenAlerts {
                code_scanning: None,
                ..with_alerts(Vec::new(), Vec::new(), Vec::new()).alerts
            },
            ..with_alerts(Vec::new(), Vec::new(), Vec::new())
        };
        assert_eq!(
            decided(CODE_SCANNING_CRITICAL_HIGH.id, Ok(&off), &settings),
            Outcome::InsufficientEvidence
        );
        // Secret scanning disabled.
        let off = RepositoryFacts {
            secret_scanning: Ok((Some("disabled".to_owned()), Some("disabled".to_owned()))),
            alerts: OpenAlerts {
                secret_scanning: None,
                ..with_alerts(Vec::new(), Vec::new(), Vec::new()).alerts
            },
            ..with_alerts(Vec::new(), Vec::new(), Vec::new())
        };
        assert_eq!(
            decided(SECRET_ALERTS_RESOLVED.id, Ok(&off), &settings),
            Outcome::InsufficientEvidence
        );
    }
}

#[test]
fn a_missing_permission_or_a_listing_cut_short_is_insufficient_and_names_the_permission() {
    let settings = AlertSettings::defaults()
        .with_days(DEPENDABOT_CRITICAL.id, "critical_days", 30)
        .with_days(SECRET_ALERTS_RESOLVED.id, "resolution_days", 30)
        .with_days(CODE_SCANNING_CRITICAL_HIGH.id, "critical_high_days", 30);
    for (rule, permission) in [
        (DEPENDABOT_CRITICAL.id, VULNERABILITY_ALERTS),
        (SECRET_ALERTS_RESOLVED.id, SECRET_SCANNING_ALERTS),
        (CODE_SCANNING_CRITICAL_HIGH.id, SECURITY_EVENTS),
    ] {
        let refused = Some(Err(Gap::missing(permission)));
        let facts = RepositoryFacts {
            alerts: OpenAlerts {
                dependabot: if rule == DEPENDABOT_CRITICAL.id {
                    refused.clone()
                } else {
                    Some(Ok(Vec::new()))
                },
                code_scanning: if rule == CODE_SCANNING_CRITICAL_HIGH.id {
                    refused.clone()
                } else {
                    Some(Ok(Vec::new()))
                },
                secret_scanning: if rule == SECRET_ALERTS_RESOLVED.id {
                    refused
                } else {
                    Some(Ok(Vec::new()))
                },
            },
            ..with_alerts(Vec::new(), Vec::new(), Vec::new())
        };
        let result = judged(rule, Ok(&facts), &settings);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{rule}");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence, "{rule}");
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        assert!(
            result.observations().iter().any(|fact| {
                fact.key == format!("{}{permission}", run::MISSING_PERMISSION_KEY)
                    && fact.detail == permission
            }),
            "{rule}"
        );
    }
    // Whether the feature is on could not be read: Administration is named, and nothing passes.
    let unread = RepositoryFacts {
        dependabot_alerts: Err(missing_administration()),
        ..with_alerts(Vec::new(), Vec::new(), Vec::new())
    };
    let result = judged(DEPENDABOT_CRITICAL.id, Ok(&unread), &settings);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.detail == ADMINISTRATION)
    );
    // A listing whose pages did not all arrive, or that GitHub limited, is never a pass.
    for reason in [
        CoverageReason::SourceUnavailable,
        CoverageReason::RateLimit,
        CoverageReason::PaginationGap,
    ] {
        let cut_short = RepositoryFacts {
            alerts: OpenAlerts {
                dependabot: Some(Err(Gap::because(reason))),
                ..with_alerts(Vec::new(), Vec::new(), Vec::new()).alerts
            },
            ..with_alerts(Vec::new(), Vec::new(), Vec::new())
        };
        assert_eq!(
            decided(DEPENDABOT_CRITICAL.id, Ok(&cut_short), &settings),
            Outcome::InsufficientEvidence
        );
    }
    // The repository itself could not be read: every alert rule records it, insufficient.
    for rule in ALERT_RULES {
        assert_eq!(
            decided(
                rule.id,
                Err(Gap::because(CoverageReason::SourceUnavailable)),
                &settings
            ),
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
    assert_eq!(
        alerts::results(
            WORKSPACE,
            &Target {
                id: REPOSITORY.to_string(),
                name: "northwind/payments-api".to_owned()
            },
            Err(missing_administration()),
            &settings,
            now(),
            now()
        )
        .iter()
        .map(|result| result.collection().rule.id)
        .collect::<Vec<_>>(),
        ALERT_RULES.map(|rule| rule.id).to_vec()
    );
}

#[test]
fn replay_judges_the_recorded_days_and_a_record_without_its_inputs_is_refused() {
    let rule = DEPENDABOT_CRITICAL.id;
    let late = with_alerts(vec![alert(5, "critical", 45)], Vec::new(), Vec::new());
    // The same alert, judged with 30 days and with 60, replays to each recorded outcome.
    let strict = judged(
        rule,
        Ok(&late),
        &AlertSettings::defaults().with_days(rule, "critical_days", 30),
    );
    let lenient = judged(
        rule,
        Ok(&late),
        &AlertSettings::defaults().with_days(rule, "critical_days", 60),
    );
    assert_eq!(
        (strict.outcome(), replayed(&strict)),
        (Outcome::Failed, Outcome::Failed)
    );
    assert_eq!(
        (lenient.outcome(), replayed(&lenient)),
        (Outcome::Passed, Outcome::Passed)
    );
    // Without a judge for the rule, a record that carries judged inputs does not replay.
    let bundle = portable::export(WORKSPACE, &strict).unwrap();
    assert!(bundle.replay(test_catalog::replayable_rules()).is_err());
}

#[test]
fn a_secret_scanning_alert_keeps_its_number_type_and_time_and_never_the_secret() {
    let secret = "ghp_example0000000000000000000000000000";
    let record = json!({
        "number": 12,
        "created_at": "2026-10-01T08:00:00Z",
        "state": "open",
        "secret_type": "github_personal_access_token",
        "secret_type_display_name": "GitHub Personal Access Token",
        "secret": secret,
        "html_url": "https://github.com/northwind/payments-api/security/secret-scanning/12"
    });
    let read = alerts::secret_scanning_alert(&record).unwrap();
    assert_eq!(read.number, 12);
    assert_eq!(read.kind, "github_personal_access_token");
    let facts = with_alerts(Vec::new(), Vec::new(), vec![read]);
    let settings =
        AlertSettings::defaults().with_days(SECRET_ALERTS_RESOLVED.id, "resolution_days", 30);
    let result = judged(SECRET_ALERTS_RESOLVED.id, Ok(&facts), &settings);
    assert_eq!(result.outcome(), Outcome::Failed);
    let exported = serde_json::to_string(&portable::export(WORKSPACE, &result).unwrap()).unwrap();
    assert!(!exported.contains(secret));
    assert!(!exported.contains("ghp_"));
    // An alert without its number or opening time makes the listing unreadable.
    assert!(alerts::secret_scanning_alert(&json!({"number": 1, "secret_type": "x"})).is_none());
    assert!(
        alerts::dependabot_alert(&json!({"number": 1, "created_at": "2026-10-01T08:00:00Z"}))
            .is_none()
    );
}

#[test]
fn every_alert_rule_has_its_days_unset_by_default_and_a_judge() {
    let judges = test_catalog::replay_judges();
    for rule in ALERT_RULES {
        let parameters = test_catalog::parameters(rule.id).expect("the rule has settings");
        assert!(!parameters.parameters.is_empty());
        for parameter in parameters.parameters {
            assert!(parameter.default.is_none(), "{}", rule.id);
        }
        assert!(
            judges.iter().any(|judge| judge.rule_id == rule.id),
            "{}",
            rule.id
        );
    }
    assert_eq!(
        alerts::RULES.map(|rule| rule.rule.id),
        ALERT_RULES.map(|rule| rule.id)
    );
}

// ---------------------------------------------------------------------------------------
// Listings against a synthetic GitHub
// ---------------------------------------------------------------------------------------

fn dependabot_record(number: u64, severity: &str) -> Value {
    json!({
        "number": number,
        "state": "open",
        "created_at": "2026-11-01T08:00:00Z",
        "security_advisory": {"severity": severity},
        "security_vulnerability": {"severity": severity}
    })
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn the_alert_listings_follow_every_cursor_and_page_and_a_broken_cursor_is_a_gap() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.dependabot_open = (1..=5).map(|number| dependabot_record(number, "critical")).collect();
        github.code_scanning_open = vec![json!({
            "number": 3,
            "state": "open",
            "created_at": "2026-11-01T08:00:00Z",
            "rule": {"id": "js/sql-injection", "severity": "error", "security_severity_level": "high"}
        })];
        github.secret_open = vec![json!({
            "number": 4,
            "state": "open",
            "created_at": "2026-11-01T08:00:00Z",
            "secret_type": "github_personal_access_token"
        })];
    });
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    let dependabot = facts.alerts.dependabot.clone().unwrap().unwrap();
    assert_eq!(
        dependabot
            .iter()
            .map(|alert| alert.number)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    assert_eq!(
        facts.alerts.code_scanning.clone().unwrap().unwrap().len(),
        1
    );
    assert_eq!(
        facts.alerts.secret_scanning.clone().unwrap().unwrap().len(),
        1
    );
    source.with(|github| {
        let cursors: Vec<&String> = github
            .requests
            .iter()
            .filter(|path| path.contains("/dependabot/alerts"))
            .collect();
        assert_eq!(cursors.len(), 3, "{cursors:?}");
        assert!(cursors.iter().all(|path| path.contains("state=open")));
        assert!(
            github
                .requests
                .iter()
                .any(|path| path.contains("/secret-scanning/alerts")
                    && path.contains("hide_secret=true"))
        );
    });
    let settings =
        AlertSettings::defaults().with_days(DEPENDABOT_CRITICAL.id, "critical_days", 3650);
    assert_eq!(
        decided(DEPENDABOT_CRITICAL.id, Ok(&facts), &settings),
        Outcome::Passed
    );

    // A next link without a cursor ends the listing as incomplete, never as a pass.
    source.with(|github| github.broken_cursor = true);
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    assert!(matches!(facts.alerts.dependabot, Some(Err(_))));
    assert_eq!(
        decided(DEPENDABOT_CRITICAL.id, Ok(&facts), &settings),
        Outcome::InsufficientEvidence
    );

    // Dependabot alerts off: the listing is not read and the tests are insufficient.
    source.with(|github| {
        github.broken_cursor = false;
        github.dependabot_alerts = false;
        github.requests.clear();
    });
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    assert_eq!(facts.alerts.dependabot, None);
    assert_eq!(
        decided(DEPENDABOT_CRITICAL.id, Ok(&facts), &settings),
        Outcome::InsufficientEvidence
    );
    source.with(|github| {
        assert!(
            !github
                .requests
                .iter()
                .any(|path| path.contains("/dependabot/alerts"))
        );
    });

    // Without the alert permissions the listings are not asked for and the gap names them.
    let source = Synthetic::new(&ALL);
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    assert_eq!(
        facts.alerts.dependabot,
        Some(Err(Gap::missing(VULNERABILITY_ALERTS)))
    );
    assert_eq!(
        facts.alerts.secret_scanning,
        Some(Err(Gap::missing(SECRET_SCANNING_ALERTS)))
    );
    source.with(|github| {
        assert!(
            !github
                .requests
                .iter()
                .any(|path| path.contains("/dependabot/alerts")
                    || path.contains("/secret-scanning/alerts"))
        );
    });
}

/// The newest check of `rule` in the harness's workspace.
async fn latest_check(test: &Harness, rule: &str) -> String {
    sqlx::query_scalar(
        "SELECT record.check_id
         FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.rule_id = $2
         ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
    )
    .bind(&test.workspace)
    .bind(rule)
    .fetch_one(&test.pool)
    .await
    .unwrap()
}

/// Exports the check as the operator and replays the file offline with the shipped judges.
async fn replay_export(test: &Harness, check: &str) -> portable::Verification {
    let response = send(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/checks/{check}/connector-record"),
        Some(json!({"workspaceId": test.workspace})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    portable::verify_judged(
        &bytes[..],
        &digest,
        test_catalog::replayable_rules(),
        &test_catalog::replay_judges(),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_judges_alerts_with_the_days_set_on_the_test_page_and_the_export_replays_them() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.dependabot_open = vec![dependabot_record(1, "critical")];
    });
    let test = harness(&source).await;
    // The days are unset: the open critical alert waits for them, and a test with none open passes.
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let outcomes = outcome_by_rule(&report["repositories"][0]);
    assert_eq!(outcomes[DEPENDABOT_CRITICAL.id], "insufficient_evidence");
    assert_eq!(outcomes[DEPENDABOT_HIGH.id], "passed");
    assert_eq!(outcomes[SECRET_ALERTS_RESOLVED.id], "passed");
    let waiting = replay_export(&test, &latest_check(&test, DEPENDABOT_CRITICAL.id).await).await;
    assert_eq!(waiting.outcome, Outcome::InsufficientEvidence);

    // One day: the alert opened on 1 November is late, and the export replays the failure with
    // the recorded day, whatever the setting says later.
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        &format!(
            "/api/test-catalog/{}/settings/critical_days",
            DEPENDABOT_CRITICAL.id
        ),
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 1}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        outcome_by_rule(&report["repositories"][0])[DEPENDABOT_CRITICAL.id],
        "failed"
    );
    let check = latest_check(&test, DEPENDABOT_CRITICAL.id).await;
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        &format!(
            "/api/test-catalog/{}/settings/critical_days",
            DEPENDABOT_CRITICAL.id
        ),
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 3650}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let failed = replay_export(&test, &check).await;
    assert_eq!(failed.outcome, Outcome::Failed);
    assert_eq!(failed.settings.len(), 1);
    test.server.abort();
}
