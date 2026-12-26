//! What Dependabot reports enters the vulnerability register, and what closes it there.

use std::collections::BTreeMap;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{Harness, Synthetic, call};

/// The second page of the listing the register takes, two alerts to a page.
const SECOND_PAGE: &str =
    "/repos/northwind/payments-api/dependabot/alerts?state=open,dismissed,auto_dismissed&after=c2";
/// The question about one alert that the listing does not hold.
const ALERT_1: &str = "/repos/northwind/payments-api/dependabot/alerts/1";
const ALERT_10: &str = "/repos/northwind/payments-api/dependabot/alerts/10";

fn alert(number: u64, state: &str) -> Value {
    json!({
        "number": number,
        "state": state,
        "created_at": "2026-06-01T08:00:00Z",
        "html_url": format!("https://github.com/northwind/payments-api/security/dependabot/{number}"),
        "dependency": {
            "package": {"ecosystem": "npm", "name": "left-pad"},
            "manifest_path": "package-lock.json"
        },
        "security_advisory": {
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "cve_id": "CVE-2026-0003",
            "summary": "Synthetic advisory",
            "severity": "high",
            "cvss_severities": {
                "cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "score": 7.5},
                "cvss_v4": {"vector_string": null, "score": 0.0}
            },
            "references": [{"url": "https://example.invalid/advisory"}]
        }
    })
}

/// An alert enters only while the feed is on. It is closed when GitHub answers that it is
/// fixed, and never because it is on no list, GitHub no longer has it, an answer was refused, somebody
/// dismissed it or alerts were turned off. A run asks about a limited number and says how many wait.
/// The workspace accepted every permission.
pub(super) async fn only_a_full_reading_closes(source: &Synthetic, test: &Harness) {
    let statuses = async || -> BTreeMap<String, (String, bool)> {
        sqlx::query_as::<_, (String, String, bool)>(
            "SELECT external_key, status, upstream_ignored FROM vulnerabilities
             WHERE workspace_id = $1 AND scanner_name = 'Dependabot'",
        )
        .bind(&test.workspace)
        .fetch_all(&test.pool)
        .await
        .unwrap()
        .into_iter()
        .map(|(key, status, ignored)| {
            let number = key.rsplit(':').next().unwrap().to_owned();
            (number, (status, ignored))
        })
        .collect()
    };
    let waiting = std::cell::Cell::new(None);
    let run = async || {
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        let feed = &report["dependabotFeed"];
        waiting.set(feed["waitingCount"].as_i64());
        feed["readState"].clone()
    };
    let is = |status: &str, ignored| (status.to_owned(), ignored);

    source.with(|github| {
        github.dependabot_open = vec![alert(3, "open"), alert(2, "open"), alert(1, "open")];
    });
    assert_eq!(run().await, Value::Null);
    assert!(statuses().await.is_empty());

    let (status, saved) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/dependabot-feed",
        Some(json!({"workspaceId": test.workspace, "memberId": "operator", "enabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    sqlx::query(
        "INSERT INTO vulnerability_policies
             (workspace_id, critical_days, high_days, medium_days, low_days,
              default_severity_scale, close_missing_on_complete_scan, updated_by_member_id)
         VALUES ($1, 7, 30, 60, 90, 'cvss_v3', true, 'operator')",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    assert_eq!(run().await, "complete");
    let mut expected = BTreeMap::from([
        ("1".to_owned(), is("open", false)),
        ("2".to_owned(), is("open", false)),
        ("3".to_owned(), is("open", false)),
    ]);
    assert_eq!(statuses().await, expected);

    source.with(|github| {
        github
            .refused
            .insert(SECOND_PAGE.to_owned(), StatusCode::INTERNAL_SERVER_ERROR);
    });
    assert_eq!(run().await, "partial");
    assert_eq!(statuses().await, expected);

    // Alerts turned off and on again: GitHub knows none of them yet.
    source.with(|github| {
        github.refused.remove(SECOND_PAGE);
        github.dependabot_open.clear();
    });
    assert_eq!(run().await, "complete");
    assert_eq!(statuses().await, expected);
    let noted = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM vulnerability_history
             WHERE workspace_id = $1 AND summary = 'Dependabot no longer lists this.'",
        )
        .bind(&test.workspace)
        .fetch_one(&test.pool)
        .await
        .unwrap()
    };
    assert_eq!(noted().await, 3);
    assert_eq!(run().await, "complete");
    assert_eq!(noted().await, 3);

    // Alert 1 is fixed, but GitHub did not answer the question about it. Alert 10 starts like alert 1.
    source.with(|github| {
        github
            .refused
            .insert(ALERT_1.to_owned(), StatusCode::INTERNAL_SERVER_ERROR);
        github.dependabot_open = vec![
            alert(10, "open"),
            alert(3, "open"),
            alert(2, "dismissed"),
            alert(1, "fixed"),
        ];
    });
    assert_eq!(run().await, "partial");
    expected.insert("2".to_owned(), is("open", true));
    expected.insert("10".to_owned(), is("open", false));
    assert_eq!(statuses().await, expected);

    source.with(|github| {
        github.refused.remove(ALERT_1);
        github.dependabot_open.remove(0);
        github.refused.insert(ALERT_10.to_owned(), StatusCode::GONE);
    });
    assert_eq!(run().await, "complete");
    assert_eq!(noted().await, 4);
    expected.insert("1".to_owned(), is("fixed", false));
    assert_eq!(statuses().await, expected);

    // A member's fix of a dismissed alert stands, for GitHub goes on listing the alert.
    sqlx::query(
        "UPDATE vulnerabilities
         SET status = 'fixed', closed_timeliness = 'on_time', closed_by_member_id = 'operator',
             closed_at = statement_timestamp(), closure_evidence_note = 'Package removed',
             closure_evidence_reference = 'CHG-1'
         WHERE workspace_id = $1 AND scanner_name = 'Dependabot' AND external_key LIKE '%:2'",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    assert_eq!(run().await, "complete");
    expected.insert("2".to_owned(), is("fixed", true));
    assert_eq!(statuses().await, expected);

    // 250 more findings missing from the list: 200 are asked about. One of these is fixed and closes,
    // although GitHub does not answer about the others. The next run asks about the other 50 first.
    sqlx::query(
        "INSERT INTO vulnerabilities
             (workspace_id, source, title, severity, severity_scale, found_at, due_date,
              policy_days_at_recording, owner_member_id, scanner_name, external_key,
              created_by_member_id, updated_by_member_id)
         SELECT workspace_id, source, title, severity, severity_scale, found_at, due_date,
                policy_days_at_recording, owner_member_id, scanner_name,
                regexp_replace(external_key, '3$', number::text),
                created_by_member_id, updated_by_member_id
         FROM vulnerabilities known, generate_series(1001, 1250) number
         WHERE known.workspace_id = $1 AND known.scanner_name = 'Dependabot'
           AND known.external_key LIKE '%:3'",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    source.with(|github| {
        github.dependabot_open.push(alert(1002, "fixed"));
        for number in (1001..=1200).filter(|number| *number != 1002) {
            github.refused.insert(
                format!("/repos/northwind/payments-api/dependabot/alerts/{number}"),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    });
    assert_eq!(run().await, "partial");
    assert_eq!((waiting.get(), noted().await), (Some(50), 4));
    expected.extend((1001..=1250).map(|number: u64| (number.to_string(), is("open", false))));
    expected.insert("1002".to_owned(), is("fixed", false));
    assert_eq!(statuses().await, expected);
    assert_eq!(run().await, "partial");
    assert_eq!(noted().await, 54);
    assert_eq!(statuses().await, expected);

    source.with(|github| {
        github.dependabot_alerts = false;
        github.dependabot_open.clear();
    });
    assert_eq!(run().await, "not_scanning");
    assert_eq!(statuses().await, expected);
}
