//! Security issues resolved within the operator's time: pass, fail, insufficient evidence,
//! pull-request filtering, zero-issue tracking confirmation, offline replay from recorded inputs
//! and settings, synthetic GitHub paging/errors, and end-to-end router runs.

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::test_settings::{Settings, Value as SettingValue};

use super::*;
use crate::{
    connector_contract::{CheckResult, portable},
    github_tests::{
        rules::{ISSUES, SECURITY_ISSUES_RESOLVED},
        security_issues::{
            self, CONFIRMED_TRACKING_REPOSITORIES, LOOKBACK_DAYS, RESOLUTION_DAYS, SECURITY_LABEL,
            SecurityIssue,
        },
    },
};

const WORKSPACE: &str = "northwind";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn settings(
    label: Option<&str>,
    resolution_days: Option<u16>,
    lookback_days: Option<u16>,
    confirmed_repos: Option<&[&str]>,
) -> Settings {
    let mut configured = Settings::defaults(security_issues::PARAMETERS.parameters);
    if let Some(label) = label {
        configured = configured.with(
            SECURITY_LABEL.key,
            SECURITY_LABEL.normalized(SettingValue::Label {
                label: label.to_owned(),
            }),
        );
    }
    if let Some(days) = resolution_days {
        configured = configured.with(RESOLUTION_DAYS.key, SettingValue::Days { days });
    }
    if let Some(days) = lookback_days {
        configured = configured.with(LOOKBACK_DAYS.key, SettingValue::Days { days });
    }
    if let Some(repos) = confirmed_repos {
        configured = configured.with(
            CONFIRMED_TRACKING_REPOSITORIES.key,
            CONFIRMED_TRACKING_REPOSITORIES.normalized(SettingValue::Names {
                names: repos.iter().map(|repo| (*repo).to_owned()).collect(),
            }),
        );
    }
    configured
}

fn open_issue(number: u64, labels: &[&str], age: Duration) -> SecurityIssue {
    SecurityIssue {
        number,
        title: format!("Security finding #{number}"),
        labels: labels.iter().map(|label| (*label).to_owned()).collect(),
        state: "open".to_owned(),
        state_reason: None,
        created_at: now() - age,
        closed_at: None,
        html_url: Some(format!(
            "https://github.com/northwind/payments-api/issues/{number}"
        )),
    }
}

fn closed_issue_with_reason(
    number: u64,
    labels: &[&str],
    opened_ago: Duration,
    open_for: Duration,
    state_reason: Option<&str>,
) -> SecurityIssue {
    let created_at = now() - opened_ago;
    SecurityIssue {
        number,
        title: format!("Resolved security finding #{number}"),
        labels: labels.iter().map(|label| (*label).to_owned()).collect(),
        state: "closed".to_owned(),
        state_reason: state_reason.map(str::to_owned),
        created_at,
        closed_at: Some(created_at + open_for),
        html_url: Some(format!(
            "https://github.com/northwind/payments-api/issues/{number}"
        )),
    }
}

fn closed_issue(
    number: u64,
    labels: &[&str],
    opened_ago: Duration,
    open_for: Duration,
) -> SecurityIssue {
    closed_issue_with_reason(number, labels, opened_ago, open_for, Some("completed"))
}

fn with_issues(
    has_issues: Option<bool>,
    issues: Option<Result<Vec<SecurityIssue>, Gap>>,
) -> RepositoryFacts {
    RepositoryFacts {
        has_issues,
        security_issues: issues,
        ..facts(Ok(None), Ok(Vec::new()))
    }
}

fn judged(facts: Result<&RepositoryFacts, Gap>, settings: &Settings) -> CheckResult {
    security_issues::result(
        WORKSPACE,
        Target {
            id: REPOSITORY.to_string(),
            name: "northwind/payments-api".to_owned(),
        },
        facts,
        settings,
        now() - Duration::minutes(1),
        now(),
    )
}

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

fn decided(facts: Result<&RepositoryFacts, Gap>, settings: &Settings) -> Outcome {
    let result = judged(facts, settings);
    assert_eq!(replayed(&result), result.outcome());
    result.outcome()
}

fn waits_for(result: &CheckResult, label: &str) -> bool {
    result
        .observations()
        .iter()
        .any(|fact| fact.key == "setting-missing" && fact.detail.contains(label))
}

#[test]
fn closed_and_open_issues_within_resolution_time_pass_and_replay_offline() {
    let configured = settings(Some("P0-Security"), Some(7), Some(30), None);
    let issues = vec![
        // Closed exactly on the 7-day boundary, carrying different casing of the label.
        closed_issue(
            10,
            &["p0-security", "triage"],
            Duration::days(15),
            Duration::days(7),
        ),
        // Closed within SLA as not_planned still counts and records its state_reason.
        closed_issue_with_reason(
            14,
            &["p0-security"],
            Duration::days(10),
            Duration::days(4),
            Some("not_planned"),
        ),
        // Open within the 7-day SLA.
        open_issue(11, &["P0-SECURITY"], Duration::days(3)),
        // Unrelated overdue issue without the security label is ignored.
        open_issue(12, &["bug"], Duration::days(120)),
        // Old closed security issue resolved before the 30-day audit period is excluded.
        closed_issue(13, &["p0-security"], Duration::days(90), Duration::days(45)),
    ];
    let repo = with_issues(Some(true), Some(Ok(issues)));
    let result = judged(Ok(&repo), &configured);
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(replayed(&result), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(result.collection().run.window_from.is_some());

    // Evidence records issue metadata for matching in-period issues and excludes unrelated ones.
    let issue_10 = result
        .observations()
        .iter()
        .find(|fact| fact.key == "security-issue-10")
        .expect("matching issue #10 recorded");
    for expected in [
        "Resolved security finding #10",
        "p0-security",
        "closed",
        "completed",
        "https://github.com/northwind/payments-api/issues/10",
    ] {
        assert!(
            issue_10.detail.contains(expected),
            "{expected}: {}",
            issue_10.detail
        );
    }
    let issue_14 = result
        .observations()
        .iter()
        .find(|fact| fact.key == "security-issue-14")
        .expect("matching not_planned issue #14 recorded");
    assert!(
        issue_14.detail.contains("closed (not_planned)"),
        "{}",
        issue_14.detail
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "security-issue-11")
    );
    assert!(
        !result
            .observations()
            .iter()
            .any(|fact| fact.key == "security-issue-12" || fact.key == "security-issue-13")
    );

    // Comma-containing label matches only the literal label name, not two separate labels.
    let comma_settings = settings(Some("security,p0"), Some(7), Some(30), None);
    let comma_repo = with_issues(
        Some(true),
        Some(Ok(vec![
            open_issue(20, &["Security,P0"], Duration::days(2)),
            open_issue(21, &["security", "p0"], Duration::days(90)),
        ])),
    );
    assert_eq!(decided(Ok(&comma_repo), &comma_settings), Outcome::Passed);
}

#[test]
fn overdue_open_and_late_closed_issues_fail_with_metadata_and_replay_offline() {
    let configured = settings(Some("security"), Some(7), Some(30), Some(&[]));

    // Open 1 second past the 7-day deadline fails.
    let open_late = with_issues(
        Some(true),
        Some(Ok(vec![open_issue(
            41,
            &["security"],
            Duration::days(7) + Duration::seconds(1),
        )])),
    );
    let open_result = judged(Ok(&open_late), &configured);
    assert_eq!(open_result.outcome(), Outcome::Failed);
    assert_eq!(replayed(&open_result), Outcome::Failed);
    let obs_41 = open_result
        .observations()
        .iter()
        .find(|fact| fact.key == "security-issue-41")
        .expect("overdue open issue #41 named");
    for expected in [
        "Security finding #41",
        "security",
        "open",
        "2026-11-24T11:59:59Z",
        "https://github.com/northwind/payments-api/issues/41",
    ] {
        assert!(
            obs_41.detail.contains(expected),
            "{expected}: {}",
            obs_41.detail
        );
    }

    // Closed 1 second past the 7-day deadline during the audit period fails.
    let closed_late = with_issues(
        Some(true),
        Some(Ok(vec![closed_issue(
            42,
            &["Security"],
            Duration::days(20),
            Duration::days(7) + Duration::seconds(1),
        )])),
    );
    let closed_result = judged(Ok(&closed_late), &configured);
    assert_eq!(closed_result.outcome(), Outcome::Failed);
    assert_eq!(replayed(&closed_result), Outcome::Failed);
    let obs_42 = closed_result
        .observations()
        .iter()
        .find(|fact| fact.key == "security-issue-42")
        .expect("late closed issue #42 named");
    for expected in [
        "Resolved security finding #42",
        "Security",
        "closed",
        "completed",
        "2026-11-11T12:00:00Z",
        "2026-11-18T12:00:01Z",
    ] {
        assert!(
            obs_42.detail.contains(expected),
            "{expected}: {}",
            obs_42.detail
        );
    }

    // Closed late with state_reason `not_planned`, `duplicate`, or `null` is still timed from
    // `created_at` to `closed_at`, fails, records its state_reason, and replays offline.
    for (number, reason, expected_state) in [
        (45, Some("not_planned"), "state: closed (not_planned);"),
        (46, Some("duplicate"), "state: closed (duplicate);"),
        (47, None, "state: closed;"),
    ] {
        let late = with_issues(
            Some(true),
            Some(Ok(vec![closed_issue_with_reason(
                number,
                &["security"],
                Duration::days(20),
                Duration::days(7) + Duration::seconds(1),
                reason,
            )])),
        );
        let late_result = judged(Ok(&late), &configured);
        assert_eq!(late_result.outcome(), Outcome::Failed, "{reason:?}");
        assert_eq!(replayed(&late_result), Outcome::Failed, "{reason:?}");
        let obs = late_result
            .observations()
            .iter()
            .find(|fact| fact.key == format!("security-issue-{number}"))
            .expect("late closed issue recorded");
        assert!(
            obs.detail.contains(expected_state),
            "expected {expected_state} in {}",
            obs.detail
        );
    }

    // Stale open issue created long before the 30-day lookback window is still judged and fails.
    let stale_open = with_issues(
        Some(true),
        Some(Ok(vec![open_issue(43, &["security"], Duration::days(200))])),
    );
    assert_eq!(decided(Ok(&stale_open), &configured), Outcome::Failed);

    // Duplicate issue numbers (open then closed on time across listings) deduplicate cleanly.
    let duplicate = with_issues(
        Some(true),
        Some(Ok(vec![
            open_issue(44, &["security"], Duration::days(20)),
            closed_issue(44, &["security"], Duration::days(20), Duration::days(2)),
        ])),
    );
    let dedup_result = judged(Ok(&duplicate), &configured);
    assert_eq!(dedup_result.outcome(), Outcome::Passed);
    assert_eq!(replayed(&dedup_result), Outcome::Passed);
    assert_eq!(
        dedup_result
            .observations()
            .iter()
            .filter(|fact| fact.key == "security-issue-44")
            .count(),
        1
    );
}

#[test]
fn zero_matching_issues_require_repository_tracking_confirmation_to_pass() {
    let empty = with_issues(
        Some(true),
        Some(Ok(vec![open_issue(
            5,
            &["enhancement"],
            Duration::days(10),
        )])),
    );

    // Unset confirmed list -> insufficient evidence naming the setting.
    let unset_confirm = settings(Some("security"), Some(7), Some(30), None);
    let result = judged(Ok(&empty), &unset_confirm);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert!(waits_for(&result, CONFIRMED_TRACKING_REPOSITORIES.label));

    // Confirmed empty (`State::None`) -> insufficient evidence.
    let none_confirmed = settings(Some("security"), Some(7), Some(30), Some(&[]));
    assert_eq!(
        decided(Ok(&empty), &none_confirmed),
        Outcome::InsufficientEvidence
    );

    // Another repository confirmed, not this one -> insufficient evidence.
    let other_confirmed = settings(
        Some("security"),
        Some(7),
        Some(30),
        Some(&["northwind/other-repo"]),
    );
    assert_eq!(
        decided(Ok(&empty), &other_confirmed),
        Outcome::InsufficientEvidence
    );

    // This repository confirmed (case-insensitive) -> passed.
    let this_confirmed = settings(
        Some("security"),
        Some(7),
        Some(30),
        Some(&["Northwind/Payments-API"]),
    );
    assert_eq!(decided(Ok(&empty), &this_confirmed), Outcome::Passed);

    // Renamed repository is matched against the live name GitHub shows now.
    let renamed = RepositoryFacts {
        full_name: "northwind/billing-api".to_owned(),
        ..empty
    };
    assert_eq!(
        decided(Ok(&renamed), &this_confirmed),
        Outcome::InsufficientEvidence
    );
    let renamed_confirmed = settings(
        Some("security"),
        Some(7),
        Some(30),
        Some(&["northwind/billing-api"]),
    );
    assert_eq!(decided(Ok(&renamed), &renamed_confirmed), Outcome::Passed);
}

#[test]
fn unset_required_settings_missing_permission_disabled_issues_and_gaps_are_insufficient() {
    let empty = with_issues(Some(true), Some(Ok(Vec::new())));
    let confirmed = Some(&["northwind/payments-api"][..]);

    // Unset label, resolution days, or lookback window never pass even with 0 issues & confirmed repo.
    for (cfg, missing_label) in [
        (
            settings(None, Some(7), Some(30), confirmed),
            SECURITY_LABEL.label,
        ),
        (
            settings(Some("security"), None, Some(30), confirmed),
            RESOLUTION_DAYS.label,
        ),
        (
            settings(Some("security"), Some(7), None, confirmed),
            LOOKBACK_DAYS.label,
        ),
    ] {
        let result = judged(Ok(&empty), &cfg);
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{missing_label}"
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
        assert!(waits_for(&result, missing_label), "{missing_label}");
    }

    let full = settings(Some("security"), Some(7), Some(30), confirmed);

    // Missing `issues` permission names the permission, even when settings are unset.
    for cfg in [&full, &settings(None, None, None, None)] {
        let no_perm = with_issues(Some(true), Some(Err(Gap::missing(ISSUES))));
        let result = judged(Ok(&no_perm), cfg);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        assert!(result.observations().iter().any(|fact| {
            fact.key == format!("{}{ISSUES}", run::MISSING_PERMISSION_KEY) && fact.detail == ISSUES
        }));
    }

    // Issues turned off via repository metadata `has_issues: false`.
    let disabled = with_issues(Some(false), None);
    let disabled_result = judged(Ok(&disabled), &full);
    assert_eq!(disabled_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&disabled_result), Outcome::InsufficientEvidence);
    assert_eq!(
        disabled_result.collection().coverage.state(),
        CoverageState::Complete
    );

    // Issues turned off via HTTP 410 Gone documented answer.
    let gone = with_issues(
        None,
        Some(Err(Gap::answered(
            CoverageReason::SourceUnavailable,
            "GitHub answered that Issues is disabled for the repository",
        ))),
    );
    let gone_result = judged(Ok(&gone), &full);
    assert_eq!(gone_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&gone_result), Outcome::InsufficientEvidence);
    assert_eq!(
        gone_result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !gone_result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );

    // Expired/refused credentials (401) are classified as SourceUnavailable, NOT MissingPermission.
    let auth = with_issues(Some(true), Some(Err(Gap::authentication())));
    let auth_result = judged(Ok(&auth), &full);
    assert_eq!(auth_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&auth_result), Outcome::InsufficientEvidence);
    assert_eq!(
        auth_result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !auth_result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );

    // Incomplete paging, rate limit, unavailable source, and unreadable repository.
    for reason in [
        CoverageReason::PaginationGap,
        CoverageReason::RateLimit,
        CoverageReason::SourceUnavailable,
    ] {
        let gap_repo = with_issues(Some(true), Some(Err(Gap::because(reason))));
        assert_eq!(
            decided(Ok(&gap_repo), &full),
            Outcome::InsufficientEvidence,
            "{reason:?}"
        );
    }
    assert_eq!(
        decided(Err(Gap::because(CoverageReason::SourceUnavailable)), &full),
        Outcome::InsufficientEvidence
    );

    // Invalid hand-constructed SecurityIssue records are refused as unreadable, never passed.
    for bad in [
        SecurityIssue {
            state: "closed".to_owned(),
            closed_at: None,
            ..open_issue(1, &["security"], Duration::days(1))
        },
        SecurityIssue {
            state: "open".to_owned(),
            closed_at: Some(now()),
            ..open_issue(1, &["security"], Duration::days(1))
        },
        SecurityIssue {
            state: "closed".to_owned(),
            created_at: now(),
            closed_at: Some(now() - Duration::hours(1)),
            ..open_issue(1, &["security"], Duration::days(1))
        },
        SecurityIssue {
            state: "pending".to_owned(),
            ..open_issue(1, &["security"], Duration::days(1))
        },
    ] {
        let invalid_repo = with_issues(Some(true), Some(Ok(vec![bad])));
        assert_eq!(
            decided(Ok(&invalid_repo), &full),
            Outcome::InsufficientEvidence
        );
    }
}

#[test]
fn parse_issue_skips_pull_requests_drops_bodies_and_rejects_malformed_records() {
    let secret_body = "PRIVATE-EXPLOIT-DETAILS-DO-NOT-RECORD";
    let secret_comment = "INTERNAL-COMMENT-DO-NOT-RECORD";

    // Pull request carrying the security label must be skipped.
    let pr = json!({
        "number": 99,
        "title": "Fix security vulnerability",
        "labels": [{"name": "security"}],
        "state": "open",
        "created_at": "2026-01-01T00:00:00Z",
        "closed_at": null,
        "pull_request": {"url": "https://api.github.com/repos/northwind/payments-api/pulls/99"},
        "body": secret_body
    });
    assert!(security_issues::parse_issue(&pr).is_none());

    // Valid closed issue parses metadata and ignores body/comments.
    let issue_json = json!({
        "number": 100,
        "title": "TLS certificate validation bypass",
        "labels": [{"name": "security"}, "high"],
        "state": "closed",
        "state_reason": "completed",
        "created_at": "2026-11-10T08:00:00Z",
        "closed_at": "2026-11-12T08:00:00Z",
        "html_url": "https://github.com/northwind/payments-api/issues/100",
        "body": secret_body,
        "comments": 5,
        "comments_url": secret_comment
    });
    let parsed = security_issues::parse_issue(&issue_json).expect("valid issue parses");
    assert_eq!(parsed.number, 100);
    assert_eq!(parsed.title, "TLS certificate validation bypass");
    assert_eq!(parsed.labels, vec!["security", "high"]);
    assert_eq!(parsed.state, "closed");
    assert_eq!(parsed.state_reason.as_deref(), Some("completed"));
    assert_eq!(
        parsed.html_url.as_deref(),
        Some("https://github.com/northwind/payments-api/issues/100")
    );

    // Closed issues with `not_planned`, `duplicate`, and `null` state_reason parse cleanly.
    for (reason_json, expected_reason) in [
        (json!("not_planned"), Some("not_planned")),
        (json!("duplicate"), Some("duplicate")),
        (json!(null), None),
    ] {
        let candidate = json!({
            "number": 101,
            "title": "Closed security finding",
            "labels": [{"name": "security"}],
            "state": "closed",
            "state_reason": reason_json,
            "created_at": "2026-11-10T08:00:00Z",
            "closed_at": "2026-11-12T08:00:00Z",
        });
        let parsed_reason = security_issues::parse_issue(&candidate).expect("closed issue parses");
        assert_eq!(parsed_reason.state_reason.as_deref(), expected_reason);
    }

    // Exported portable JSON never contains body or comment fields.
    let repo = with_issues(Some(true), Some(Ok(vec![parsed])));
    let result = judged(
        Ok(&repo),
        &settings(Some("security"), Some(7), Some(30), None),
    );
    assert_eq!(result.outcome(), Outcome::Passed);
    let exported = serde_json::to_string(&portable::export(WORKSPACE, &result).unwrap()).unwrap();
    assert!(!exported.contains(secret_body));
    assert!(!exported.contains(secret_comment));

    // Malformed records are rejected.
    for invalid in [
        json!({"number": 0, "title": "x", "labels": [], "state": "open", "created_at": "2026-11-01T00:00:00Z"}),
        json!({"number": 1, "title": "  ", "labels": [], "state": "open", "created_at": "2026-11-01T00:00:00Z"}),
        json!({"number": 1, "title": "x", "labels": [123], "state": "open", "created_at": "2026-11-01T00:00:00Z"}),
        json!({"number": 1, "title": "x", "labels": [], "state": "unknown", "created_at": "2026-11-01T00:00:00Z"}),
        json!({"number": 1, "title": "x", "labels": [], "state": "open", "created_at": "2026-11-01T00:00:00Z", "closed_at": "2026-11-02T00:00:00Z"}),
        json!({"number": 1, "title": "x", "labels": [], "state": "closed", "created_at": "2026-11-02T00:00:00Z"}),
        json!({"number": 1, "title": "x", "labels": [], "state": "closed", "created_at": "2026-11-02T00:00:00Z", "closed_at": "2026-11-01T00:00:00Z"}),
        json!({"number": 1, "title": "x", "labels": [], "state": "open", "created_at": "2026-11-01T00:00:00Z", "state_reason": 42}),
        json!({"number": 1, "title": "x", "labels": [], "state": "open", "created_at": "2026-11-01T00:00:00Z", "html_url": 42}),
    ] {
        assert!(
            security_issues::parse_issue(&invalid).is_none(),
            "{invalid}"
        );
    }

    // Catalog parameters have no defaults, repo validator enforces GitHub bounds, and judge is shipped.
    let params = test_catalog::parameters(SECURITY_ISSUES_RESOLVED.id).expect("parameters shipped");
    assert_eq!(params.parameters.len(), 4);
    assert!(
        params
            .parameters
            .iter()
            .all(|param| param.default.is_none())
    );
    assert!(
        test_catalog::replay_judges()
            .iter()
            .any(|judge| judge.rule_id == SECURITY_ISSUES_RESOLVED.id)
    );
    assert!(
        CONFIRMED_TRACKING_REPOSITORIES.accepts(&SettingValue::Names {
            names: vec!["northwind/payments-api".to_owned()]
        })
    );
    for bad_repo in ["payments-api", "northwind/..", "../payments-api", "a/b/c"] {
        assert!(
            !CONFIRMED_TRACKING_REPOSITORIES.accepts(&SettingValue::Names {
                names: vec![bad_repo.to_owned()]
            }),
            "{bad_repo}"
        );
    }
}

#[test]
fn replay_uses_recorded_settings_and_refuses_impossible_or_tampered_inputs() {
    let issue = open_issue(55, &["security"], Duration::days(15));
    let repo = with_issues(Some(true), Some(Ok(vec![issue])));

    // Same issue replays independently under strict (7d -> Failed) and lenient (30d -> Passed) settings.
    let strict = judged(
        Ok(&repo),
        &settings(Some("security"), Some(7), Some(30), None),
    );
    let lenient = judged(
        Ok(&repo),
        &settings(Some("security"), Some(30), Some(30), None),
    );
    assert_eq!(
        (strict.outcome(), replayed(&strict)),
        (Outcome::Failed, Outcome::Failed)
    );
    assert_eq!(
        (lenient.outcome(), replayed(&lenient)),
        (Outcome::Passed, Outcome::Passed)
    );
    // Without a judge, a record carrying judged inputs cannot replay.
    let bundle = portable::export(WORKSPACE, &strict).unwrap();
    assert!(bundle.replay(test_catalog::replayable_rules()).is_err());

    let valid_settings = settings(
        Some("security"),
        Some(7),
        Some(30),
        Some(&["northwind/payments-api"]),
    );
    let replay_with = |judged_value: Value, recorded_settings: Settings| {
        (security_issues::JUDGE.judge)(&portable::Judged {
            settings: recorded_settings,
            judged: &judged_value,
            finished_at: now(),
        })
    };

    let valid_inputs = json!({
        "repository": "northwind/payments-api",
        "issuesFeature": "enabled",
        "listed": true,
        "windowFrom": "2026-11-01T12:00:00Z",
        "matchingCount": 1,
        "openCount": 0,
        "closedCount": 1,
        "oldestOpenCreatedAt": null,
        "longestClosed": {
            "createdAt": "2026-11-10T12:00:00Z",
            "closedAt": "2026-11-15T12:00:00Z"
        }
    });
    assert_eq!(
        replay_with(valid_inputs.clone(), valid_settings.clone()),
        Some(Outcome::Passed)
    );

    // Impossible counts, overflows, invalid timestamps, inconsistent flags, and bad repo names are refused.
    for invalid in [
        // open + closed != matching
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 2,
            "openCount": 1,
            "closedCount": 0,
            "oldestOpenCreatedAt": "2026-11-20T12:00:00Z",
            "longestClosed": null
        }),
        // Overflow in open + closed
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 0,
            "openCount": usize::MAX,
            "closedCount": 1,
            "oldestOpenCreatedAt": "2026-11-20T12:00:00Z",
            "longestClosed": {"createdAt": "2026-11-10T12:00:00Z", "closedAt": "2026-11-15T12:00:00Z"}
        }),
        // openCount > 0 without oldestOpenCreatedAt
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 1,
            "openCount": 1,
            "closedCount": 0,
            "oldestOpenCreatedAt": null,
            "longestClosed": null
        }),
        // closedCount == 0 with longestClosed
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 0,
            "openCount": 0,
            "closedCount": 0,
            "oldestOpenCreatedAt": null,
            "longestClosed": {"createdAt": "2026-11-10T12:00:00Z", "closedAt": "2026-11-15T12:00:00Z"}
        }),
        // closedAt < createdAt
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 1,
            "openCount": 0,
            "closedCount": 1,
            "oldestOpenCreatedAt": null,
            "longestClosed": {"createdAt": "2026-11-15T12:00:00Z", "closedAt": "2026-11-10T12:00:00Z"}
        }),
        // closedAt before windowFrom
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 1,
            "openCount": 0,
            "closedCount": 1,
            "oldestOpenCreatedAt": null,
            "longestClosed": {"createdAt": "2026-10-01T12:00:00Z", "closedAt": "2026-10-15T12:00:00Z"}
        }),
        // windowFrom after finished_at
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": true,
            "windowFrom": "2026-12-02T12:00:00Z",
            "matchingCount": 0,
            "openCount": 0,
            "closedCount": 0,
            "oldestOpenCreatedAt": null,
            "longestClosed": null
        }),
        // listed true with disabled feature
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "disabled",
            "listed": true,
            "windowFrom": "2026-11-01T12:00:00Z",
            "matchingCount": 0,
            "openCount": 0,
            "closedCount": 0,
            "oldestOpenCreatedAt": null,
            "longestClosed": null
        }),
        // listed false with non-zero count
        json!({
            "repository": "northwind/payments-api",
            "issuesFeature": "enabled",
            "listed": false,
            "windowFrom": null,
            "matchingCount": 1,
            "openCount": 1,
            "closedCount": 0,
            "oldestOpenCreatedAt": "2026-11-20T12:00:00Z",
            "longestClosed": null
        }),
        // invalid repository name
        json!({
            "repository": "northwind/..",
            "issuesFeature": "enabled",
            "listed": false,
            "windowFrom": null,
            "matchingCount": 0,
            "openCount": 0,
            "closedCount": 0,
            "oldestOpenCreatedAt": null,
            "longestClosed": null
        }),
    ] {
        assert_eq!(
            replay_with(invalid.clone(), valid_settings.clone()),
            None,
            "{invalid}"
        );
    }

    // Non-conforming recorded settings (empty, unnormalized label, uppercase repo, wrong label) are refused.
    assert_eq!(
        replay_with(valid_inputs.clone(), Settings::new(Vec::new())),
        None
    );
    let mut untrimmed_label = valid_settings.clone().into_vec();
    untrimmed_label[0].state = open_compliance_connectors::test_settings::State::Operator {
        value: SettingValue::Label {
            label: " security ".to_owned(),
        },
    };
    assert_eq!(
        replay_with(valid_inputs.clone(), Settings::new(untrimmed_label)),
        None
    );
    let mut uppercase_repo = valid_settings.clone().into_vec();
    uppercase_repo[3].state = open_compliance_connectors::test_settings::State::Operator {
        value: SettingValue::Names {
            names: vec!["Northwind/Payments-API".to_owned()],
        },
    };
    assert_eq!(
        replay_with(valid_inputs.clone(), Settings::new(uppercase_repo)),
        None
    );
    let mut wrong_label = valid_settings.into_vec();
    wrong_label[0].label = "Wrong label".to_owned();
    assert_eq!(replay_with(valid_inputs, Settings::new(wrong_label)), None);

    // Checked arithmetic refuses timestamp overflow instead of panicking.
    let near_max = DateTime::<Utc>::MAX_UTC - Duration::days(1);
    let overflow_inputs = json!({
        "repository": "northwind/payments-api",
        "issuesFeature": "enabled",
        "listed": true,
        "windowFrom": near_max - Duration::days(30),
        "matchingCount": 1,
        "openCount": 1,
        "closedCount": 0,
        "oldestOpenCreatedAt": near_max,
        "longestClosed": null
    });
    assert_eq!(
        (security_issues::JUDGE.judge)(&portable::Judged {
            settings: settings(Some("security"), Some(7), Some(30), None),
            judged: &overflow_inputs,
            finished_at: DateTime::<Utc>::MAX_UTC,
        }),
        None
    );
}

#[test]
fn many_overdue_issues_stay_within_export_limit_and_count_the_rest() {
    // Mix hundreds of within-SLA issues BEFORE overdue open and overdue closed issues so export
    // trimming must prioritize overdue issues first rather than dropping them behind compliant ones.
    const COMPLIANT_PER_KIND: u64 = 300;
    const CLOSED_START: u64 = COMPLIANT_PER_KIND + 1;
    const COMPLIANT_TOTAL: u64 = COMPLIANT_PER_KIND * 2;
    const OVERDUE_START: u64 = COMPLIANT_TOTAL + 1;
    let mut mixed: Vec<SecurityIssue> = (1..=COMPLIANT_PER_KIND)
        .map(|number| open_issue(number, &["security"], Duration::days(2)))
        .chain((CLOSED_START..=COMPLIANT_TOTAL).map(|number| {
            closed_issue(number, &["security"], Duration::days(10), Duration::days(2))
        }))
        .collect();
    for number in OVERDUE_START..OVERDUE_START + 5 {
        mixed.push(open_issue(number, &["security"], Duration::days(45)));
    }
    for (offset, reason) in [
        (5, Some("not_planned")),
        (6, Some("duplicate")),
        (7, None),
        (8, Some("completed")),
        (9, Some("not_planned")),
    ] {
        mixed.push(closed_issue_with_reason(
            OVERDUE_START + offset,
            &["security"],
            Duration::days(25),
            Duration::days(12),
            reason,
        ));
    }
    let mixed_total = mixed.len();
    let mixed_repo = with_issues(Some(true), Some(Ok(mixed)));
    let mixed_result = judged(
        Ok(&mixed_repo),
        &settings(Some("security"), Some(7), Some(30), None),
    );
    assert_eq!(mixed_result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &mixed_result));
    assert_eq!(replayed(&mixed_result), Outcome::Failed);
    let listed_keys: Vec<&str> = mixed_result
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("security-issue-"))
        .map(|fact| fact.key.as_str())
        .collect();
    assert!(
        listed_keys.len() > 10 && listed_keys.len() < mixed_total,
        "{}",
        listed_keys.len()
    );
    // Every overdue open and closed issue must be retained ahead of the within-SLA issues
    // (reversing IssueStanding::order fills the export budget with within-SLA issues and drops all
    // ten overdue issues).
    let listed_set: std::collections::BTreeSet<&str> = listed_keys.iter().copied().collect();
    for overdue_number in OVERDUE_START..OVERDUE_START + 10 {
        let key = format!("security-issue-{overdue_number}");
        assert!(
            listed_set.contains(key.as_str()),
            "overdue issue {key} was displaced by within-SLA issues during export trimming"
        );
    }
    let not_planned_key = format!("security-issue-{}", OVERDUE_START + 5);
    assert!(mixed_result.observations().iter().any(|fact| {
        fact.key == not_planned_key && fact.detail.contains("closed (not_planned)")
    }));
    assert!(mixed_result.observations().iter().any(|fact| {
        fact.key == "security-issues-not-listed"
            && fact
                .detail
                .starts_with(&(mixed_total - listed_keys.len()).to_string())
    }));

    // Even when all 500 issues are overdue, the record stays within the portable export bound.
    const ALL_OVERDUE: usize = 500;
    let overdue: Vec<SecurityIssue> = (1..=ALL_OVERDUE as u64)
        .map(|number| open_issue(number, &["security"], Duration::days(45)))
        .collect();
    let repo = with_issues(Some(true), Some(Ok(overdue)));
    let result = judged(
        Ok(&repo),
        &settings(Some("security"), Some(7), Some(30), None),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert_eq!(replayed(&result), Outcome::Failed);
    let named = result
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("security-issue-"))
        .count();
    assert!(named > 0 && named < ALL_OVERDUE, "{named}");
    assert!(result.observations().iter().any(|fact| {
        fact.key == "security-issues-not-listed"
            && fact.detail.starts_with(&(ALL_OVERDUE - named).to_string())
    }));
}

// ---------------------------------------------------------------------------------------
// Synthetic GitHub collection tests
// ---------------------------------------------------------------------------------------

async fn read_with_issues(
    source: &Synthetic,
    query: Option<(&str, DateTime<Utc>)>,
    limit: std::time::Duration,
) -> Result<RepositoryFacts, Gap> {
    let (transport, credentials, server) = serve(source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let reading = collect::repository_with_issues(
        &transport,
        &credentials,
        &installation,
        NonZeroU64::new(REPOSITORY).unwrap(),
        query,
        limit,
    );
    let repository = if limit == UNLIMITED {
        reading.await
    } else {
        guarded(reading).await
    };
    server.abort();
    repository
}

fn issue_record(
    number: u64,
    labels: &[&str],
    state: &str,
    created_at: &str,
    closed_at: Option<&str>,
    updated_at: &str,
) -> Value {
    json!({
        "number": number,
        "title": format!("Issue #{number}"),
        "labels": labels.iter().map(|name| json!({"name": name})).collect::<Vec<_>>(),
        "state": state,
        "state_reason": if state == "closed" { json!("completed") } else { json!(null) },
        "created_at": created_at,
        "closed_at": closed_at,
        "updated_at": updated_at,
        "html_url": format!("https://github.com/northwind/payments-api/issues/{number}"),
        "body": "SENSITIVE-ISSUE-BODY-MUST-NEVER-BE-STORED"
    })
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn synthetic_github_reads_open_and_closed_pages_skips_prs_and_catches_untouched_open_issues()
{
    let source = Synthetic::new(&EVERY);
    let since = now() - Duration::days(30);
    source.with(|github| {
        github.issues = vec![
            // Stale open security issue created AND last updated 200 days ago (before `since`!).
            issue_record(
                1,
                &["security"],
                "open",
                "2026-05-01T12:00:00Z",
                None,
                "2026-05-01T12:00:00Z",
            ),
            // Two more recent open issues to force multi-page open listing (2 per page).
            issue_record(
                2,
                &["Security"],
                "open",
                "2026-11-28T12:00:00Z",
                None,
                "2026-11-28T12:00:00Z",
            ),
            issue_record(
                3,
                &["security"],
                "open",
                "2026-11-29T12:00:00Z",
                None,
                "2026-11-29T12:00:00Z",
            ),
            // Two more recent open issues so open paging spans 3 pages even after removing #1:
            // page 1 -> dual `after=c2&page=2` -> cursor-only `after=c4`.
            issue_record(
                9,
                &["security"],
                "open",
                "2026-11-29T12:00:00Z",
                None,
                "2026-11-29T12:00:00Z",
            ),
            issue_record(
                10,
                &["security"],
                "open",
                "2026-11-29T12:00:00Z",
                None,
                "2026-11-29T12:00:00Z",
            ),
            // Overdue pull request with the security label (must be skipped!).
            json!({
                "number": 4,
                "title": "Old security PR",
                "labels": [{"name": "security"}],
                "state": "open",
                "created_at": "2026-01-01T12:00:00Z",
                "closed_at": null,
                "updated_at": "2026-11-30T12:00:00Z",
                "pull_request": {"url": "https://api.github.com/repos/northwind/payments-api/pulls/4"}
            }),
            // Three closed issues in window to force multi-page closed listing.
            issue_record(
                5,
                &["security"],
                "closed",
                "2026-11-10T12:00:00Z",
                Some("2026-11-12T12:00:00Z"),
                "2026-11-12T12:00:00Z",
            ),
            json!({
                "number": 6,
                "title": "Issue #6",
                "labels": [{"name": "security"}],
                "state": "closed",
                "state_reason": "not_planned",
                "created_at": "2026-11-14T12:00:00Z",
                "closed_at": "2026-11-16T12:00:00Z",
                "updated_at": "2026-11-16T12:00:00Z",
                "html_url": "https://github.com/northwind/payments-api/issues/6",
                "body": "SENSITIVE-ISSUE-BODY-MUST-NEVER-BE-STORED"
            }),
            issue_record(
                7,
                &["security"],
                "closed",
                "2026-11-18T12:00:00Z",
                Some("2026-11-20T12:00:00Z"),
                "2026-11-20T12:00:00Z",
            ),
            // Old closed issue resolved before `since` but commented on recently (excluded from period).
            issue_record(
                8,
                &["security"],
                "closed",
                "2026-01-01T12:00:00Z",
                Some("2026-06-01T12:00:00Z"),
                "2026-11-25T12:00:00Z",
            ),
        ];
    });

    let facts = read_with_issues(&source, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    let listed = facts.security_issues.as_ref().unwrap().as_ref().unwrap();
    let numbers: Vec<u64> = listed.iter().map(|issue| issue.number).collect();
    assert!(
        numbers.contains(&1),
        "untouched open issue #1 must be caught: {numbers:?}"
    );
    assert!(
        numbers.contains(&3),
        "second page of open issues must be read: {numbers:?}"
    );
    assert!(
        numbers.contains(&10),
        "third cursor-only page of open issues must be read: {numbers:?}"
    );
    assert!(
        numbers.contains(&7),
        "second page of closed issues must be read: {numbers:?}"
    );
    assert!(
        !numbers.contains(&4),
        "pull request #4 must be skipped: {numbers:?}"
    );
    assert_eq!(
        listed
            .iter()
            .find(|issue| issue.number == 6)
            .and_then(|issue| issue.state_reason.as_deref()),
        Some("not_planned"),
        "closed issue #6 should preserve state_reason=not_planned"
    );

    let cfg = settings(Some("security"), Some(7), Some(30), None);
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::Failed);

    // Removing the stale open issue #1 leaves only in-SLA issues, the excluded old closed issue #8,
    // and the ignored overdue PR #4 -> passes!
    source.with(|github| {
        github.issues.retain(|item| item["number"] != json!(1));
        github.requests.clear();
    });
    let facts = read_with_issues(&source, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::Passed);
    source.with(|github| {
        assert!(
            github
                .requests
                .iter()
                .any(|path| path.contains("/issues?labels=security&state=open&after=c2&page=2")),
            "{:?}",
            github.requests
        );
        assert!(
            github
                .requests
                .iter()
                .any(|path| path.ends_with("/issues?labels=security&state=open&after=c4")),
            "{:?}",
            github.requests
        );
        assert!(
            github
                .requests
                .iter()
                .any(|path| path.contains("/issues?labels=security&state=closed&after=c2&page=2")),
            "{:?}",
            github.requests
        );
    });

    // Comma-containing label omits `labels=` on GitHub and filters locally.
    source.with(|github| {
        github.issues = vec![
            issue_record(
                30,
                &["security,p0"],
                "open",
                "2026-11-29T12:00:00Z",
                None,
                "2026-11-29T12:00:00Z",
            ),
            issue_record(
                31,
                &["security", "p0"],
                "open",
                "2026-01-01T12:00:00Z",
                None,
                "2026-01-01T12:00:00Z",
            ),
        ];
        github.requests.clear();
    });
    let facts = read_with_issues(&source, Some(("security,p0", since)), UNLIMITED)
        .await
        .unwrap();
    let comma_cfg = settings(Some("security,p0"), Some(7), Some(30), None);
    assert_eq!(decided(Ok(&facts), &comma_cfg), Outcome::Passed);
    source.with(|github| {
        assert!(
            github
                .requests
                .iter()
                .any(|path| path.contains("/issues?labels=&state=open")),
            "{:?}",
            github.requests
        );
    });
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn synthetic_github_handles_missing_permission_disabled_issues_410_401_and_paging_errors() {
    let since = now() - Duration::days(30);
    let cfg = settings(
        Some("security"),
        Some(7),
        Some(30),
        Some(&["northwind/payments-api"]),
    );

    // Without `issues` permission, `/issues` is never requested and the gap names `issues`.
    let no_issues_perm = Synthetic::new(&ALL);
    let facts = read_with_issues(&no_issues_perm, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    assert_eq!(facts.security_issues, Some(Err(Gap::missing(ISSUES))));
    let result = judged(Ok(&facts), &cfg);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(result.observations().iter().any(|fact| {
        fact.key == format!("{}{ISSUES}", run::MISSING_PERMISSION_KEY) && fact.detail == ISSUES
    }));
    no_issues_perm.with(|github| {
        assert!(!github.requests.iter().any(|path| path.contains("/issues")));
    });

    // `has_issues: false` on repository metadata skips `/issues` and yields insufficient evidence.
    let disabled = Synthetic::new(&EVERY);
    disabled.with(|github| github.has_issues = Some(false));
    let facts = read_with_issues(&disabled, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    assert_eq!(facts.has_issues, Some(false));
    assert_eq!(facts.security_issues, None);
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::InsufficientEvidence);
    disabled.with(|github| {
        assert!(!github.requests.iter().any(|path| path.contains("/issues")));
    });

    // HTTP 410 Gone on `/issues` yields SourceUnavailable with documented answer (not MissingPermission).
    let gone = Synthetic::new(&EVERY);
    gone.with(|github| {
        github.has_issues = None;
        github.refused.insert(
            "/repos/northwind/payments-api/issues?labels=security&state=open&page=1".to_owned(),
            StatusCode::GONE,
        );
    });
    let facts = read_with_issues(&gone, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    let Some(Err(gap)) = facts.security_issues else {
        panic!("expected 410 gap, got {:?}", facts.security_issues);
    };
    assert_eq!(gap.reason, CoverageReason::SourceUnavailable);
    assert!(gap.answer.is_some());
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::InsufficientEvidence);

    // HTTP 401 Unauthorized yields SourceUnavailable (expired credentials != missing permission).
    let auth_error = Synthetic::new(&EVERY);
    auth_error.with(|github| {
        github.refused.insert(
            "/repos/northwind/payments-api/issues?labels=security&state=open&page=1".to_owned(),
            StatusCode::UNAUTHORIZED,
        );
    });
    let facts = read_with_issues(&auth_error, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    let Some(Err(gap)) = facts.security_issues else {
        panic!("expected 401 gap, got {:?}", facts.security_issues);
    };
    assert_eq!(gap.reason, CoverageReason::SourceUnavailable);
    assert!(gap.permission.is_none());
    assert!(gap.answer.is_none());
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::InsufficientEvidence);

    // Rate limit on the second listing (closed issues) makes the result insufficient.
    let rate_limited = Synthetic::new(&EVERY);
    rate_limited.with(|github| {
        github.refused.insert(
            "/repos/northwind/payments-api/issues?labels=security&state=closed&page=1".to_owned(),
            StatusCode::TOO_MANY_REQUESTS,
        );
    });
    let facts = read_with_issues(&rate_limited, Some(("security", since)), UNLIMITED)
        .await
        .unwrap();
    assert_eq!(
        facts.security_issues,
        Some(Err(Gap::because(CoverageReason::RateLimit)))
    );
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::InsufficientEvidence);

    // Stalled `/issues` leaves base repository settings and alerts read.
    let stalled = Synthetic::new(&EVERY);
    stalled.with(|github| {
        github.stalled.insert("issues");
    });
    let facts = read_with_issues(&stalled, Some(("security", since)), READ_LIMIT)
        .await
        .expect("repository settings stay read when issues stalls");
    assert!(
        stalled.with(|github| github.stalled_hits.contains("issues")),
        "issues endpoint was never reached before READ_LIMIT expired"
    );
    assert_eq!(
        facts.security_issues,
        Some(Err(Gap::because(CoverageReason::SourceUnavailable)))
    );
    assert_eq!(decided(Ok(&facts), &cfg), Outcome::InsufficientEvidence);
    assert_eq!(facts.alerts.dependabot, Some(Ok(Vec::new())));
}

// ---------------------------------------------------------------------------------------
// End-to-end router + PostgreSQL integration test
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_judges_security_issues_with_test_page_settings_and_replays_offline() {
    use super::alerts::{latest_check, replay_export};

    let rule = SECURITY_ISSUES_RESOLVED.id;
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.issues = vec![
            issue_record(
                10,
                &["security"],
                "open",
                "2026-01-01T00:00:00Z",
                None,
                "2026-01-01T00:00:00Z",
            ),
            json!({
                "number": 11,
                "title": "Overdue PR with security label",
                "labels": [{"name": "security"}],
                "state": "open",
                "created_at": "2026-01-01T00:00:00Z",
                "closed_at": null,
                "updated_at": "2026-11-30T00:00:00Z",
                "pull_request": {"url": "https://api.github.com/repos/northwind/payments-api/pulls/11"}
            }),
        ];
    });
    let test = &harness(&source).await;
    let run = || async move {
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        outcome_by_rule(&report["repositories"][0])[rule].clone()
    };
    let set = |parameter: &'static str, change: Value| async move {
        let (status, body) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            &format!("/api/test-catalog/{rule}/settings/{parameter}"),
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{parameter}: {body}");
    };

    // All settings unset -> insufficient evidence.
    assert_eq!(run().await, "insufficient_evidence");

    // Set security label, resolution time, and audit period -> overdue open issue fails.
    set(
        SECURITY_LABEL.key,
        json!({"state": "operator", "value": {"kind": "label", "label": "security"}}),
    )
    .await;
    set(
        RESOLUTION_DAYS.key,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    set(
        LOOKBACK_DAYS.key,
        json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
    )
    .await;
    assert_eq!(run().await, "failed");
    let failed_check = latest_check(test, rule).await;

    // Remove the overdue real issue (leaving only the overdue PR with the security label):
    // zero real security issues without tracking confirmation -> insufficient evidence.
    source.with(|github| {
        github.issues.retain(|item| item["number"] != json!(10));
    });
    assert_eq!(run().await, "insufficient_evidence");

    // Confirm this repository tracks security issues -> passes with zero real issues (PR ignored).
    set(
        CONFIRMED_TRACKING_REPOSITORIES.key,
        json!({"state": "operator", "value": {"kind": "names", "names": ["Northwind/Payments-API"]}}),
    )
    .await;
    assert_eq!(run().await, "passed");
    let passed_check = latest_check(test, rule).await;

    // Clearing settings later does not alter offline replay of earlier recorded checks.
    set(RESOLUTION_DAYS.key, json!({"state": "cleared"})).await;
    set(
        CONFIRMED_TRACKING_REPOSITORIES.key,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(
        replay_export(test, &failed_check).await.outcome,
        Outcome::Failed
    );
    assert_eq!(
        replay_export(test, &passed_check).await.outcome,
        Outcome::Passed
    );
    test.server.abort();
}
