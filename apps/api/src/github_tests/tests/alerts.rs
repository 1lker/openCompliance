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
        about: kind.to_owned(),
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

#[test]
fn a_missing_permission_or_a_listing_cut_short_is_insufficient_and_names_the_permission() {
    let settings = AlertSettings::defaults()
        .with_days(DEPENDABOT_CRITICAL.id, "critical_days", 30)
        .with_days(SECRET_ALERTS_RESOLVED.id, "resolution_days", 30)
        .with_days(CODE_SCANNING_CRITICAL_HIGH.id, "critical_days", 30)
        .with_days(CODE_SCANNING_CRITICAL_HIGH.id, "high_days", 30);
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
    // An empty listing and historical analysis cannot clear an explicit scanning refusal.
    let mut disabled = with_alerts(Vec::new(), Vec::new(), Vec::new());
    disabled.code_scanning = CodeScanning {
        default_setup: Ok(CodeScanningState::Disabled),
        analyses: Some(Ok(CodeScanningState::On)),
    };
    assert_eq!(
        decided(CODE_SCANNING_CRITICAL_HIGH.id, Ok(&disabled), &settings),
        Outcome::InsufficientEvidence
    );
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
pub(super) async fn latest_check(test: &Harness, rule: &str) -> String {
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
pub(super) async fn replay_export(test: &Harness, check: &str) -> portable::Verification {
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

// ---------------------------------------------------------------------------------------
// Replay of recorded inputs, named alerts and listings read as GitHub documents them
// ---------------------------------------------------------------------------------------

/// What the shipped judge of `rule` makes of `judged` recorded with `settings`.
fn judge(rule: &str, judged: &Value, settings: &AlertSettings) -> Option<Outcome> {
    let judge = alerts::JUDGES
        .iter()
        .find(|judge| judge.rule_id == rule)
        .unwrap();
    (judge.judge)(&portable::Judged {
        settings: settings.0[index(rule)].clone(),
        judged,
        finished_at: now(),
    })
}

fn group(setting: &str, open: usize, oldest: Option<&str>) -> Value {
    json!({"setting": setting, "open": open, "oldestOpenedAt": oldest})
}

#[test]
fn replay_refuses_inputs_its_rule_does_not_record() {
    let rule = DEPENDABOT_CRITICAL.id;
    let settings = AlertSettings::defaults().with_days(rule, "critical_days", 30);
    let recorded = |listed: bool, groups: Vec<Value>| json!({"feature": "on", "listed": listed, "groups": groups});
    assert_eq!(
        judge(
            rule,
            &recorded(true, vec![group("critical_days", 0, None)]),
            &settings
        ),
        Some(Outcome::Passed)
    );
    assert_eq!(
        judge(rule, &recorded(false, Vec::new()), &settings),
        Some(Outcome::InsufficientEvidence)
    );
    for invalid in [
        // Listed in full, with no group, another rule's setting, an unknown one or one too many.
        recorded(true, Vec::new()),
        recorded(true, vec![group("high_days", 0, None)]),
        recorded(true, vec![group("wrong", 0, None)]),
        recorded(
            true,
            vec![
                group("critical_days", 0, None),
                group("critical_days", 0, None),
            ],
        ),
        // Groups from a listing that was not read in full.
        recorded(false, vec![group("critical_days", 0, None)]),
        // Open alerts without the oldest opening time, or an opening time without an alert.
        recorded(true, vec![group("critical_days", 5, None)]),
        recorded(
            true,
            vec![group("critical_days", 0, Some("2026-11-01T08:00:00Z"))],
        ),
    ] {
        assert_eq!(judge(rule, &invalid, &settings), None, "{invalid}");
    }
    // Recorded settings that leave out the rule's parameter, or are another rule's, are refused.
    let valid = recorded(true, vec![group("critical_days", 0, None)]);
    let critical = alerts::JUDGES
        .iter()
        .find(|judge| judge.rule_id == rule)
        .unwrap();
    for recorded_settings in [
        open_compliance_connectors::test_settings::Settings::new(Vec::new()),
        AlertSettings::defaults()
            .with_days(DEPENDABOT_HIGH.id, "high_days", 30)
            .0[index(DEPENDABOT_HIGH.id)]
        .clone(),
    ] {
        assert_eq!(
            (critical.judge)(&portable::Judged {
                settings: recorded_settings,
                judged: &valid,
                finished_at: now(),
            }),
            None
        );
    }
    // Each judge reads its own rule's settings, each group in order.
    let rule = DEPENDABOT_MEDIUM_LOW.id;
    let settings = AlertSettings::defaults()
        .with_days(rule, "medium_days", 30)
        .with_days(rule, "low_days", 30);
    assert_eq!(
        judge(
            rule,
            &recorded(
                true,
                vec![group("medium_days", 0, None), group("low_days", 0, None)]
            ),
            &settings
        ),
        Some(Outcome::Passed)
    );
    for invalid in [
        recorded(
            true,
            vec![group("low_days", 0, None), group("medium_days", 0, None)],
        ),
        recorded(true, vec![group("medium_days", 0, None)]),
        recorded(true, vec![group("critical_days", 0, None)]),
    ] {
        assert_eq!(judge(rule, &invalid, &settings), None, "{invalid}");
    }
}

#[test]
fn a_code_scanning_alert_reads_only_a_documented_security_severity_and_a_secret_alert_needs_its_type()
 {
    let code = |rule: Value| {
        json!({
            "number": 1,
            "created_at": "2026-10-01T08:00:00Z",
            "rule": rule,
            "tool": {"name": "CodeQL"}
        })
    };
    for (severity, kind) in [
        (json!("critical"), "critical"),
        (json!("high"), "high"),
        (json!(null), "none"),
    ] {
        let rule = json!({"id": "js/sql-injection", "security_severity_level": severity});
        assert_eq!(alerts::code_scanning_alert(&code(rule)).unwrap().kind, kind);
    }
    // A rule that is not a security rule has no security severity.
    assert_eq!(
        alerts::code_scanning_alert(&code(json!({"id": "js/unused-local-variable"})))
            .unwrap()
            .kind,
        "none"
    );
    // A severity GitHub does not document, or no rule to read it from, makes the listing
    // unreadable rather than an alert no rule judges.
    for rule in [
        json!({"id": "js/sql-injection", "security_severity_level": "CRITICAL"}),
        json!({"id": "js/sql-injection", "security_severity_level": "HIGH"}),
        json!({"id": "js/sql-injection", "security_severity_level": ""}),
        json!({"id": "js/sql-injection", "security_severity_level": 4}),
        json!(null),
        json!("js/sql-injection"),
    ] {
        assert!(
            alerts::code_scanning_alert(&code(rule.clone())).is_none(),
            "{rule}"
        );
    }
    assert!(
        alerts::code_scanning_alert(&json!({"number": 1, "created_at": "2026-10-01T08:00:00Z"}))
            .is_none()
    );

    let secret = |kind: Value| {
        json!({
            "number": 1,
            "created_at": "2026-10-01T08:00:00Z",
            "secret_type": kind,
            "validity": "active"
        })
    };
    assert!(
        alerts::secret_scanning_alert(&secret(json!("github_personal_access_token"))).is_some()
    );
    for kind in [json!(""), json!(null), json!(4)] {
        assert!(
            alerts::secret_scanning_alert(&secret(kind.clone())).is_none(),
            "{kind}"
        );
    }
}

/// Every alert rule's days set to `days`.
fn every_days(days: u16) -> AlertSettings {
    AlertSettings::defaults()
        .with_days(DEPENDABOT_CRITICAL.id, "critical_days", days)
        .with_days(DEPENDABOT_HIGH.id, "high_days", days)
        .with_days(DEPENDABOT_MEDIUM_LOW.id, "medium_days", days)
        .with_days(DEPENDABOT_MEDIUM_LOW.id, "low_days", days)
        .with_days(CODE_SCANNING_CRITICAL_HIGH.id, "critical_days", days)
        .with_days(CODE_SCANNING_CRITICAL_HIGH.id, "high_days", days)
        .with_days(SECRET_ALERTS_RESOLVED.id, "resolution_days", days)
}

/// The observation that names alert `number`, if the result names it.
fn named_alert(result: &CheckResult, number: u64) -> Option<String> {
    result
        .observations()
        .iter()
        .find(|fact| fact.key.ends_with(&format!("-alert-{number}")))
        .map(|fact| fact.detail.clone())
}

#[test]
fn a_result_names_each_late_or_waiting_alert_with_its_metadata_and_never_the_secret() {
    let secret = "ghp_example0000000000000000000000000000";
    let dependabot = alerts::dependabot_alert(&json!({
        "number": 41,
        "state": "open",
        "created_at": "2026-09-01T08:00:00Z",
        "security_advisory": {"severity": "critical", "ghsa_id": "GHSA-9xp4-q2v8-cv4c", "cve_id": "CVE-2026-31337"},
        "security_vulnerability": {"severity": "critical"},
        "dependency": {"package": {"name": "left-pad", "ecosystem": "npm"}}
    }))
    .unwrap();
    let code = alerts::code_scanning_alert(&json!({
        "number": 42,
        "state": "open",
        "created_at": "2026-09-01T08:00:00Z",
        "rule": {"id": "js/sql-injection", "severity": "error", "security_severity_level": "high"},
        "tool": {"name": "CodeQL"}
    }))
    .unwrap();
    let leaked = alerts::secret_scanning_alert(&json!({
        "number": 43,
        "state": "open",
        "created_at": "2026-09-01T08:00:00Z",
        "secret_type": "github_personal_access_token",
        "validity": "active",
        "secret": secret
    }))
    .unwrap();
    let facts = with_alerts(vec![dependabot], vec![code], vec![leaked]);
    for (rule, number, kept) in [
        (
            DEPENDABOT_CRITICAL.id,
            41,
            &[
                "2026-09-01",
                "critical",
                "left-pad",
                "npm",
                "GHSA-9xp4-q2v8-cv4c",
                "CVE-2026-31337",
            ][..],
        ),
        (
            CODE_SCANNING_CRITICAL_HIGH.id,
            42,
            &["2026-09-01", "high", "js/sql-injection", "CodeQL"][..],
        ),
        (
            SECRET_ALERTS_RESOLVED.id,
            43,
            &["2026-09-01", "github_personal_access_token", "active"][..],
        ),
    ] {
        // Late: named in the exported record with its metadata.
        let late = judged(rule, Ok(&facts), &every_days(30));
        assert_eq!(late.outcome(), Outcome::Failed, "{rule}");
        let named = named_alert(&late, number).expect("the late alert is named");
        let exported = serde_json::to_string(&portable::export(WORKSPACE, &late).unwrap()).unwrap();
        for field in kept {
            assert!(named.contains(field), "{rule} {field}");
            assert!(exported.contains(field), "{rule} {field}");
        }
        assert!(!exported.contains(secret), "{rule}");
        // Within its days: not named.
        assert_eq!(
            named_alert(&judged(rule, Ok(&facts), &every_days(400)), number),
            None,
            "{rule}"
        );
        // Days not set: named while it waits for them.
        let waiting = judged(rule, Ok(&facts), &AlertSettings::defaults());
        assert_eq!(waiting.outcome(), Outcome::InsufficientEvidence, "{rule}");
        assert!(named_alert(&waiting, number).is_some(), "{rule}");
    }
}

fn scanning_record(number: u64) -> Value {
    json!({
        "number": number,
        "state": "open",
        "created_at": "2026-11-01T08:00:00Z",
        "rule": {"id": "js/sql-injection", "severity": "error", "security_severity_level": "high"},
        "tool": {"name": "CodeQL"},
        "secret_type": "github_personal_access_token"
    })
}

fn numbers(listing: &Option<evaluate::Source<Vec<Alert>>>) -> Vec<u64> {
    listing
        .clone()
        .unwrap()
        .unwrap()
        .iter()
        .map(|alert| alert.number)
        .collect()
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn the_scanning_listings_follow_either_link_form_read_the_default_branch_and_count_each_alert_once()
 {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.code_scanning_open = (1..=5).map(scanning_record).collect();
        github.secret_open = (1..=5).map(scanning_record).collect();
        // Alert 2 moved to the next page while the pages were read.
        github.dependabot_open = [1, 2, 2, 3]
            .into_iter()
            .map(|number| dependabot_record(number, "critical"))
            .collect();
    });
    for by_cursor in [false, true] {
        source.with(|github| {
            github.scanning_by_cursor = by_cursor;
            github.requests.clear();
        });
        let (_, repository, _) = read(&source).await;
        let facts = repository.unwrap();
        assert_eq!(
            numbers(&facts.alerts.code_scanning),
            [1, 2, 3, 4, 5],
            "{by_cursor}"
        );
        assert_eq!(
            numbers(&facts.alerts.secret_scanning),
            [1, 2, 3, 4, 5],
            "{by_cursor}"
        );
        assert_eq!(numbers(&facts.alerts.dependabot), [1, 2, 3]);
        source.with(|github| {
            let listed: Vec<&String> = github
                .requests
                .iter()
                .filter(|path| path.contains("/code-scanning/alerts"))
                .collect();
            assert_eq!(listed.len(), 3, "{listed:?}");
            assert!(
                listed
                    .iter()
                    .all(|path| path.ends_with("ref=refs/heads/main"))
            );
        });
    }
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn a_refused_scanning_listing_is_read_as_github_documents_its_answer() {
    let code = "/repos/northwind/payments-api/code-scanning/alerts?state=open&ref=refs/heads/main";
    let secret = "/repos/northwind/payments-api/secret-scanning/alerts?state=open&hide_secret=true";
    for (path, status, body, reason, documented) in [
        // GitHub documents 404 as a public repository or secret scanning disabled.
        (
            secret,
            StatusCode::NOT_FOUND,
            None,
            CoverageReason::SourceUnavailable,
            true,
        ),
        // Documented 403 body for disabled secret scanning is classified, not a missing permission.
        (
            secret,
            StatusCode::FORBIDDEN,
            Some(json!({
                "message": "Secret scanning is disabled on this repository.",
                "documentation_url": "https://docs.github.com/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository",
                "status": "403"
            })),
            CoverageReason::SourceUnavailable,
            true,
        ),
        // Bare or permission-refusal 403 fails closed as MissingPermission.
        (
            secret,
            StatusCode::FORBIDDEN,
            None,
            CoverageReason::MissingPermission,
            false,
        ),
        (
            secret,
            StatusCode::TOO_MANY_REQUESTS,
            None,
            CoverageReason::RateLimit,
            false,
        ),
        // GitHub documents 403 with GHAS message as OutOfLicence, and code scanning disabled as
        // SourceUnavailable; bare or permission-refusal 403 fails closed as MissingPermission.
        (
            code,
            StatusCode::FORBIDDEN,
            Some(json!({
                "message": "Advanced Security must be enabled for this repository to use code scanning.",
                "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                "status": "403"
            })),
            CoverageReason::OutOfLicence,
            true,
        ),
        (
            code,
            StatusCode::FORBIDDEN,
            Some(json!({
                "message": "Code scanning is not enabled for this repository",
                "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                "status": "403"
            })),
            CoverageReason::SourceUnavailable,
            true,
        ),
        (
            code,
            StatusCode::FORBIDDEN,
            Some(json!({
                "message": "Resource not accessible by integration",
                "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                "status": "403"
            })),
            CoverageReason::MissingPermission,
            false,
        ),
        (
            code,
            StatusCode::FORBIDDEN,
            None,
            CoverageReason::MissingPermission,
            false,
        ),
        (
            code,
            StatusCode::NOT_FOUND,
            None,
            CoverageReason::SourceUnavailable,
            true,
        ),
        (
            code,
            StatusCode::TOO_MANY_REQUESTS,
            None,
            CoverageReason::RateLimit,
            false,
        ),
    ] {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            github.refused.insert(path.to_owned(), status);
            if let Some(body) = body {
                github.refused_bodies.insert(path.to_owned(), body);
            }
        });
        let (_, repository, _) = read(&source).await;
        let facts = repository.unwrap();
        let (rule, listing) = if path == code {
            (CODE_SCANNING_CRITICAL_HIGH.id, &facts.alerts.code_scanning)
        } else {
            (SECRET_ALERTS_RESOLVED.id, &facts.alerts.secret_scanning)
        };
        let Some(Err(gap)) = listing else {
            panic!("{path} {status}: {listing:?}");
        };
        assert_eq!(
            (gap.reason, gap.permission, gap.answer.is_some()),
            (reason, None, documented),
            "{path} {status}"
        );
        let result = judged(rule, Ok(&facts), &every_days(30));
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.reasons(), &[reason]);
        assert!(
            !result
                .observations()
                .iter()
                .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY)),
            "{path} {status}"
        );
        // The base settings and the other listings stay read.
        assert_eq!(facts.alerts.dependabot, Some(Ok(Vec::new())));
    }
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn a_slow_alert_listing_leaves_the_settings_and_the_other_listings_read() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.secret_open = vec![scanning_record(4)];
    });
    let (_, repository, _) = read(&source).await;
    let answered = repository.unwrap();
    let settings = every_days(3650);
    for stalled in [
        "dependabot-alerts",
        "code-scanning-alerts",
        "secret-scanning-alerts",
    ] {
        source.with(|github| {
            github.stalled = BTreeSet::from([stalled]);
            github.stalled_hits.clear();
        });
        let (_, repository, _) = read_within(&source, READ_LIMIT).await;
        assert!(
            source.with(|github| github.stalled_hits.contains(stalled)),
            "{stalled} endpoint was never reached before READ_LIMIT expired"
        );
        let facts = repository.expect("the settings are read");
        assert_eq!(
            evaluate::repository(&facts).map(|evaluation| evaluation.outcome),
            evaluate::repository(&answered).map(|evaluation| evaluation.outcome),
            "{stalled}"
        );
        let unanswered = Some(Err(Gap::because(CoverageReason::SourceUnavailable)));
        for (key, rule, listing, read) in [
            (
                "dependabot-alerts",
                DEPENDABOT_CRITICAL.id,
                &facts.alerts.dependabot,
                &answered.alerts.dependabot,
            ),
            (
                "code-scanning-alerts",
                CODE_SCANNING_CRITICAL_HIGH.id,
                &facts.alerts.code_scanning,
                &answered.alerts.code_scanning,
            ),
            (
                "secret-scanning-alerts",
                SECRET_ALERTS_RESOLVED.id,
                &facts.alerts.secret_scanning,
                &answered.alerts.secret_scanning,
            ),
        ] {
            if key == stalled {
                assert_eq!(listing, &unanswered, "{stalled}");
                assert_eq!(
                    decided(rule, Ok(&facts), &settings),
                    Outcome::InsufficientEvidence,
                    "{stalled}"
                );
            } else {
                assert_eq!(listing, read, "{stalled} {key}");
                assert_eq!(
                    decided(rule, Ok(&facts), &settings),
                    Outcome::Passed,
                    "{stalled} {key}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_scheduled_job_judges_alerts_with_the_days_saved_on_the_test_page() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.dependabot_open = vec![dependabot_record(1, "critical")];
    });
    let test = harness(&source).await;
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
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/schedule",
        Some(json!({"workspaceId": test.workspace, "memberId": "operator", "intervalHours": 24, "enabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "UPDATE github_check_schedules SET next_due_at = LEAST(next_due_at, statement_timestamp()), lease_expires_at = NULL
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    let settings = github_schedule::settings().unwrap();
    assert!(
        github_schedule::run_once(&test.state, &settings)
            .await
            .unwrap()
    );
    let (status, report) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    // The alert opened on 1 November is older than the one day saved; unset days would wait.
    assert_eq!(
        outcome_by_rule(&report["repositories"][0])[DEPENDABOT_CRITICAL.id],
        "failed"
    );
    let recorded = replay_export(&test, &latest_check(&test, DEPENDABOT_CRITICAL.id).await).await;
    assert_eq!(recorded.outcome, Outcome::Failed);
    test.server.abort();
}
