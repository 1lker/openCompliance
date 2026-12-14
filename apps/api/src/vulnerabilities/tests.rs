use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    config::DueSoonWindow,
    vulnerabilities::constants::{
        DEFAULT_CRITICAL_DAYS, DEFAULT_HIGH_DAYS, DEFAULT_LOW_DAYS, DEFAULT_MEDIUM_DAYS,
    },
};

mod bulk;
mod sort;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn build_app(pool: PgPool, due_soon: Option<u16>) -> Router {
    let state = AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    match due_soon {
        Some(days) => app.layer(Extension(DueSoonWindow::of(days))),
        None => app,
    }
}

async fn raw_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    payload: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = match payload {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, bytes.to_vec())
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = raw_request(app, method, path, Some(cookie), payload).await;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn sign_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    display_name: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .execute(pool)
    .await
    .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn today_utc() -> NaiveDate {
    Utc::now().date_naive()
}

#[test]
fn due_date_computation_and_reference_normalization_handle_edge_cases() {
    use crate::vulnerabilities::types::{
        compute_due_date, format_human_date, normalize_cvss_score, normalize_references,
    };

    let found = NaiveDate::from_ymd_opt(2026, 1, 15).unwrap();
    assert_eq!(format_human_date(found), "15 Jan 2026");
    assert_eq!(
        format_human_date(NaiveDate::from_ymd_opt(2026, 11, 5).unwrap()),
        "5 Nov 2026"
    );
    assert_eq!(
        compute_due_date(found, 30).ok().unwrap(),
        NaiveDate::from_ymd_opt(2026, 2, 14).unwrap()
    );
    assert!(compute_due_date(found, 5000).is_ok());
    assert!(compute_due_date(found, 0).is_err());
    assert!(compute_due_date(found, -1).is_err());
    assert!(compute_due_date(NaiveDate::from_ymd_opt(9999, 12, 30).unwrap(), 10).is_err());
    assert!(compute_due_date(found, 4_000_000).is_err());

    assert_eq!(normalize_cvss_score(Some(9.8)).ok().unwrap(), Some(98));
    assert_eq!(normalize_cvss_score(Some(0.0)).ok().unwrap(), Some(0));
    assert_eq!(normalize_cvss_score(Some(10.0)).ok().unwrap(), Some(100));
    assert!(normalize_cvss_score(Some(10.1)).is_err());
    assert!(normalize_cvss_score(Some(-0.1)).is_err());
    assert!(normalize_cvss_score(Some(f64::NAN)).is_err());

    let refs = normalize_references(&[
        "  CVE-2026-0002 ".into(),
        "".into(),
        "CVE-2026-0001".into(),
        "CVE-2026-0002".into(),
    ])
    .ok()
    .unwrap();
    assert_eq!(refs, vec!["CVE-2026-0001", "CVE-2026-0002"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_deadline_defaults_and_immutable_due_date_after_policy_change() {
    let pool = pool().await;
    let app = build_app(pool.clone(), Some(7));
    let workspace = access::random_token().unwrap();
    let op = sign_in(
        &app,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;

    // Default policy uses FedRAMP POA&M timelines (30/30/90/180) and CVSS v3.1.
    let (status, body) = call(&app, Method::GET, "/api/vulnerabilities/policy", &op, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["criticalDays"], DEFAULT_CRITICAL_DAYS);
    assert_eq!(body["policy"]["highDays"], DEFAULT_HIGH_DAYS);
    assert_eq!(body["policy"]["mediumDays"], DEFAULT_MEDIUM_DAYS);
    assert_eq!(body["policy"]["lowDays"], DEFAULT_LOW_DAYS);
    assert_eq!(body["policy"]["defaultSeverityScale"], "cvss_v3");
    assert_eq!(body["policy"]["closeMissingOnCompleteScan"], false);
    assert_eq!(body["policy"]["isDefault"], true);

    // Configure workspace policy: high = 14 days.
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "policy-1",
            "criticalDays": 7,
            "highDays": 14,
            "mediumDays": 45,
            "lowDays": 90,
            "defaultSeverityScale": "cvss_v4",
            "closeMissingOnCompleteScan": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["highDays"], 14);
    assert_eq!(body["policy"]["isDefault"], false);

    // Record a high-severity finding today -> gets dueDate = today + 14 days.
    let today = today_utc();
    let expected_first_due = today.checked_add_days(Days::new(14)).unwrap();
    let create_payload = json!({
        "workspaceId": workspace,
        "memberId": "op-a",
        "requestId": "vuln-create-1",
        "source": "penetration_test",
        "title": "JWT signature bypass in admin endpoint",
        "description": "Reported in Q4 penetration test.",
        "severity": "high",
        "cvssScore": 8.6,
        "cvssVector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N",
        "foundAt": today.format("%Y-%m-%d").to_string(),
        "ownerMemberId": "op-a",
        "references": ["https://advisory.example/pt-01", "CVE-2026-1001"],
    });
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(create_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let vuln_id = created["vulnerability"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created["vulnerability"]["dueDate"],
        expected_first_due.format("%Y-%m-%d").to_string()
    );
    assert_eq!(created["vulnerability"]["policyDaysAtRecording"], 14);
    assert_eq!(created["vulnerability"]["severityScale"], "cvss_v4");
    assert_eq!(
        created["vulnerability"]["owner"]["displayName"],
        "Priya Shah"
    );
    assert_eq!(created["vulnerability"]["timeliness"], "within_deadline");

    // Exact retry returns 200; mismatched requestId returns 409.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(create_payload),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, err) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "vuln-create-1",
            "source": "manual",
            "title": "Different title",
            "severity": "low",
            "foundAt": today.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "request_id_reused");

    // Change policy later to high = 60 days.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "policy-2",
            "criticalDays": 10,
            "highDays": 60,
            "mediumDays": 90,
            "lowDays": 180,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Existing finding's due date did NOT move!
    let (status, detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{vuln_id}"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        detail["vulnerability"]["dueDate"],
        expected_first_due.format("%Y-%m-%d").to_string()
    );
    assert_eq!(detail["vulnerability"]["policyDaysAtRecording"], 14);

    // New high-severity finding recorded after the policy change gets 60 days.
    let expected_second_due = today.checked_add_days(Days::new(60)).unwrap();
    let (status, second) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "vuln-create-2",
            "source": "manual",
            "title": "Second high finding after policy update",
            "severity": "high",
            "foundAt": today.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        second["vulnerability"]["dueDate"],
        expected_second_due.format("%Y-%m-%d").to_string()
    );
    assert_eq!(second["vulnerability"]["policyDaysAtRecording"], 60);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fixing_on_time_vs_late_keeps_late_permanent_and_separates_open_past_due() {
    let pool = pool().await;
    let app = build_app(pool.clone(), Some(7));
    let workspace = access::random_token().unwrap();
    let op = sign_in(
        &app,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;

    let today = today_utc();
    let old_found = today.checked_sub_days(Days::new(50)).unwrap();

    // Finding 1: found today (due in 30 days) -> will be fixed on time.
    let (status, on_time_body) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fix-f1",
            "source": "manual",
            "title": "On-time fix candidate",
            "severity": "high",
            "foundAt": today.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let f1 = on_time_body["vulnerability"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Finding 2: found 50 days ago (due 20 days ago) -> open_past_due, then fixed late permanently.
    let (status, late_body) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fix-f2",
            "source": "manual",
            "title": "Late fix candidate",
            "severity": "high",
            "foundAt": old_found.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let f2 = late_body["vulnerability"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(late_body["vulnerability"]["timeliness"], "open_past_due");

    // Finding 3: found 50 days ago, stays open past due.
    let (status, past_due_body) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fix-f3",
            "source": "manual",
            "title": "Still open past due",
            "severity": "high",
            "foundAt": old_found.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let f3 = past_due_body["vulnerability"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Fixing without closure evidence is refused.
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{f1}/fix"),
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fix-missing-ev",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "closure_evidence_required");

    // Fix F1 on time with evidence note.
    let (status, fixed1) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{f1}/fix"),
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fix-f1-done",
            "evidenceNote": "Upgraded dependency to patched release 2.4.1.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fixed1["vulnerability"]["status"], "fixed");
    assert_eq!(fixed1["vulnerability"]["closedTimeliness"], "on_time");
    assert_eq!(fixed1["vulnerability"]["timeliness"], "on_time");
    assert_eq!(fixed1["vulnerability"]["everClosedLate"], false);

    // Editing a fixed finding directly is refused (must reopen first).
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{f1}"),
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "edit-closed",
            "title": "Attempt edit",
            "description": "",
            "ownerMemberId": "op-a",
            "severityScale": "cvss_v3",
            "status": "open",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "vulnerability_not_open");

    // Fix F2 late with evidence reference.
    let (status, fixed2) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{f2}/fix"),
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fix-f2-done",
            "evidenceReference": "https://github.com/org/repo/pull/412",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fixed2["vulnerability"]["status"], "fixed");
    assert_eq!(fixed2["vulnerability"]["closedTimeliness"], "late");
    assert_eq!(fixed2["vulnerability"]["timeliness"], "late");
    assert_eq!(fixed2["vulnerability"]["everClosedLate"], true);

    // Updating policy to 365 days does NOT clear late status on F2.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "policy-loosen",
            "criticalDays": 365,
            "highDays": 365,
            "mediumDays": 365,
            "lowDays": 365,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Reopening and re-fixing F2 STILL keeps late permanently!
    let (status, reopened) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{f2}/reopen"),
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "reopen-f2",
            "reason": "Regression spotted in staging verification.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reopened["vulnerability"]["status"], "open");
    assert_eq!(reopened["vulnerability"]["everClosedLate"], true);

    let (status, refixed2) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{f2}/fix"),
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "refix-f2",
            "evidenceNote": "Final regression fix verified.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refixed2["vulnerability"]["closedTimeliness"], "late");
    assert_eq!(refixed2["vulnerability"]["timeliness"], "late");
    assert_eq!(refixed2["vulnerability"]["everClosedLate"], true);

    // Timeliness filters strictly separate on_time, late, and open_past_due.
    for (filter, expected_id) in [("on_time", &f1), ("late", &f2), ("open_past_due", &f3)] {
        let (status, list) = call(
            &app,
            Method::GET,
            &format!("/api/vulnerabilities?timeliness={filter}"),
            &op,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let items = list["vulnerabilities"].as_array().unwrap();
        assert_eq!(items.len(), 1, "filter {filter} returned wrong count");
        assert_eq!(items[0]["id"], expected_id.as_str());
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn false_positive_requires_reason_and_second_person() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let workspace = access::random_token().unwrap();
    let op_a = sign_in(
        &app,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;
    let op_b = sign_in(
        &app,
        &pool,
        &workspace,
        "op-b",
        "Hannah Kim",
        Role::Operator,
    )
    .await;
    let today = today_utc().format("%Y-%m-%d").to_string();

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fp-vuln",
            "source": "scanner_import",
            "title": "Banner version mismatch false alert",
            "severity": "medium",
            "foundAt": today,
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let vuln_id = created["vulnerability"]["id"].as_str().unwrap().to_owned();

    // Blank reason is refused with 400 reason_required.
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/false-positive"),
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fp-blank",
            "reason": "   ",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "reason_required");

    // Operator A proposes false positive with reason; status stays open until second person confirms.
    let (status, proposed) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/false-positive"),
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fp-prop-1",
            "reason": "Backported security patch is installed on Debian LTS package.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(proposed["vulnerability"]["status"], "open");
    let proposal_id = proposed["vulnerability"]["falsePositiveProposal"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Same person cannot confirm their own false positive!
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/false-positive/{proposal_id}/decision"),
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "fp-self-confirm",
            "decision": "confirmed",
            "reason": "Self confirming should fail.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "second_person_required");

    // Second operator confirming with blank reason is refused.
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/false-positive/{proposal_id}/decision"),
        &op_b,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "fp-b-blank",
            "decision": "confirmed",
            "reason": "",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "reason_required");

    // Second operator confirms with reason -> status becomes false_positive.
    let (status, confirmed) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/false-positive/{proposal_id}/decision"),
        &op_b,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "fp-b-confirm",
            "decision": "confirmed",
            "reason": "Verified dpkg changelog confirms CVE backport is applied.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(confirmed["vulnerability"]["status"], "false_positive");
    assert_eq!(confirmed["vulnerability"]["timeliness"], "false_positive");
    assert_eq!(
        confirmed["vulnerability"]["falsePositiveProposal"]["proposedBy"]["displayName"],
        "Priya Shah"
    );
    assert_eq!(
        confirmed["vulnerability"]["falsePositiveProposal"]["decision"]["decidedBy"]["displayName"],
        "Hannah Kim"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn acceptance_requires_independent_approver_and_expired_acceptance_returns_to_open() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let workspace = access::random_token().unwrap();
    let op_a = sign_in(
        &app,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;
    let op_b = sign_in(
        &app,
        &pool,
        &workspace,
        "op-b",
        "Hannah Kim",
        Role::Operator,
    )
    .await;

    let today = today_utc();
    let old_found = today.checked_sub_days(Days::new(45)).unwrap();
    let future_expiry = today.checked_add_days(Days::new(10)).unwrap();

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "acc-vuln",
            "source": "manual",
            "title": "Legacy TLS cipher on internal printer VLAN",
            "severity": "high",
            "foundAt": old_found.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let vuln_id = created["vulnerability"]["id"].as_str().unwrap().to_owned();

    // Past or today expiry date is refused.
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/acceptances"),
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "acc-bad-date",
            "reason": "Isolated network segment.",
            "expiresOn": today.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_expiry_date");

    // Operator A proposes acceptance.
    let (status, proposed) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/acceptances"),
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "acc-prop-1",
            "reason": "Isolated printer VLAN with compensating firewall ACL until hardware replacement.",
            "expiresOn": future_expiry.format("%Y-%m-%d").to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(proposed["vulnerability"]["status"], "open");
    let acceptance_id = proposed["vulnerability"]["acceptance"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Proposer cannot self-approve!
    let (status, err) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/acceptances/{acceptance_id}/decision"),
        &op_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "acc-self-approve",
            "decision": "approved",
            "reason": "Self approval must fail.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "approver_is_proposer");

    // Second operator with Approval approves.
    let (status, approved) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/acceptances/{acceptance_id}/decision"),
        &op_b,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "acc-b-approve",
            "decision": "approved",
            "reason": "Compensating firewall isolation verified; expires before hardware refresh.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(approved["vulnerability"]["status"], "accepted");
    assert_eq!(approved["vulnerability"]["timeliness"], "accepted");
    assert_eq!(approved["vulnerability"]["acceptanceExpired"], false);

    // Filter status=accepted includes it, status=open excludes it.
    let (_, list_acc) = call(
        &app,
        Method::GET,
        "/api/vulnerabilities?status=accepted",
        &op_a,
        None,
    )
    .await;
    assert_eq!(list_acc["vulnerabilities"].as_array().unwrap().len(), 1);
    let (_, list_open) = call(
        &app,
        Method::GET,
        "/api/vulnerabilities?status=open",
        &op_a,
        None,
    )
    .await;
    assert_eq!(list_open["vulnerabilities"].as_array().unwrap().len(), 0);

    // Expire the acceptance in DB (yesterday UTC) -> finding immediately returns to open & open_past_due!
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let vuln_id_num: i64 = vuln_id.parse().unwrap();
    let acc_id_num: i64 = acceptance_id.parse().unwrap();
    sqlx::query(
        "UPDATE vulnerability_acceptances SET expires_on = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(acc_id_num)
    .bind(yesterday)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE vulnerabilities SET accepted_expires_on = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(vuln_id_num)
    .bind(yesterday)
    .execute(&pool)
    .await
    .unwrap();

    let (status, detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{vuln_id}"),
        &op_a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["vulnerability"]["status"], "open");
    assert_eq!(detail["vulnerability"]["timeliness"], "open_past_due");
    assert_eq!(detail["vulnerability"]["acceptanceExpired"], true);
    assert_eq!(detail["vulnerability"]["acceptance"]["state"], "expired");

    let (_, list_open_after) = call(
        &app,
        Method::GET,
        "/api/vulnerabilities?status=open",
        &op_a,
        None,
    )
    .await;
    assert_eq!(
        list_open_after["vulnerabilities"].as_array().unwrap().len(),
        1
    );
    assert_eq!(list_open_after["summary"]["open"], 1);
    assert_eq!(list_open_after["summary"]["accepted"], 0);
    let (_, list_acc_after) = call(
        &app,
        Method::GET,
        "/api/vulnerabilities?status=accepted",
        &op_a,
        None,
    )
    .await;
    assert_eq!(
        list_acc_after["vulnerabilities"].as_array().unwrap().len(),
        0
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_preview_idempotent_reimport_and_complete_scan_closure_rule() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let workspace = access::random_token().unwrap();
    let op = sign_in(
        &app,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;

    // Create a Program scope entry so CSV can resolve it by name.
    let (status, scope_resp) = call(
        &app,
        Method::POST,
        "/api/program/scope",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "scope-payments",
            "kind": "system",
            "name": "Payments API",
            "description": "Core card payments service.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let scope_id = scope_resp["entry"]["id"].as_str().unwrap().to_owned();

    let today = today_utc();
    let d1 = today
        .checked_sub_days(Days::new(5))
        .unwrap()
        .format("%Y-%m-%d")
        .to_string();
    let d2 = today
        .checked_sub_days(Days::new(2))
        .unwrap()
        .format("%Y-%m-%d")
        .to_string();

    // Invalid CSV row prevents apply.
    let bad_csv = format!(
        "external_key,title,severity,found_at\n\
         ext-1,Valid finding,high,{d1}\n\
         ext-2,Bad severity,extreme,{d2}\n"
    );
    let (status, preview_bad) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": false,
            "csv": bad_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview_bad["canApply"], false);
    assert_eq!(preview_bad["summary"]["errorCount"], 1);

    let (status, err) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "imp-bad",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": false,
            "csv": bad_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_csv_rows");

    // Valid 2-row CSV import.
    let full_csv = format!(
        "external_key,title,description,severity,cvss_score,found_at,affected_scope,references\n\
         ext-1,OpenSSL memory disclosure,Heap read in TLS handshake,critical,9.1,{d1},Payments API,CVE-2026-2001;https://advisory.example/2001\n\
         ext-2,Weak cookie flags,Missing Secure attribute,medium,5.3,{d2},Payments API,CVE-2026-2002\n"
    );
    let (status, preview1) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": false,
            "csv": full_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview1["canApply"], true);
    assert_eq!(preview1["summary"]["newCount"], 2);

    let (status, apply1) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "imp-1",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": false,
            "csv": full_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(apply1["summary"]["createdCount"], 2);
    assert_eq!(apply1["summary"]["closedAsFixedCount"], 0);

    // Re-importing the exact same CSV with a NEW requestId creates ZERO duplicates!
    let (status, apply2) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "imp-2",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": false,
            "csv": full_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(apply2["summary"]["createdCount"], 0);
    assert_eq!(apply2["summary"]["updatedCount"], 0);
    assert_eq!(apply2["summary"]["unchangedCount"], 2);
    assert_eq!(apply2["summary"]["closedAsFixedCount"], 0);

    // Incomplete scan omitting ext-2 closes NOTHING.
    let partial_csv = format!(
        "external_key,title,description,severity,cvss_score,found_at,affected_scope,references\n\
         ext-1,OpenSSL memory disclosure,Updated description text,critical,9.1,{d1},Payments API,CVE-2026-2001;https://advisory.example/2001\n"
    );
    let (status, apply_incomplete) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "imp-3",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": false,
            "csv": partial_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(apply_incomplete["summary"]["updatedCount"], 1);
    assert_eq!(apply_incomplete["summary"]["closedAsFixedCount"], 0);
    assert_eq!(apply_incomplete["closeMissingApplied"], false);

    // Complete scan STILL closes nothing while policy closeMissingOnCompleteScan is false!
    let (status, apply_complete_disabled) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "imp-4",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": true,
            "csv": partial_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(apply_complete_disabled["summary"]["closedAsFixedCount"], 0);
    assert_eq!(apply_complete_disabled["closeMissingApplied"], false);

    // Enable documented policy rule closeMissingOnCompleteScan = true.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "policy-autoclose",
            "criticalDays": 30,
            "highDays": 30,
            "mediumDays": 90,
            "lowDays": 180,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Preview confirms ext-2 will close as fixed on complete scan.
    let (status, preview_close) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": true,
            "csv": partial_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview_close["closeMissingPolicyEnabled"], true);
    assert_eq!(preview_close["summary"]["missingFromScanCount"], 1);
    assert_eq!(preview_close["summary"]["willCloseCount"], 1);
    assert_eq!(
        preview_close["missingFromScan"][0]["willCloseAsFixed"],
        true
    );

    // Apply complete scan -> ext-2 closes as fixed with scan batch evidence.
    let (status, apply_close) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "imp-5",
            "source": "scanner_import",
            "scannerName": "trivy-prod",
            "scanComplete": true,
            "csv": partial_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(apply_close["closeMissingApplied"], true);
    assert_eq!(apply_close["summary"]["closedAsFixedCount"], 1);

    // Period filter and scope filter return exact matching findings.
    let (status, list_period) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities?scopeId={scope_id}&foundFrom={d2}&foundTo={d2}"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = list_period["vulnerabilities"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["externalKey"], "ext-2");
    assert_eq!(items[0]["status"], "fixed");
    assert_eq!(items[0]["affectedScope"]["name"], "Payments API");
    assert!(items[0]["closureScanBatchId"].as_str().is_some());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_scoping_participant_403_and_cross_workspace_404_are_enforced() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws1 = access::random_token().unwrap();
    let ws2 = access::random_token().unwrap();

    let op1 = sign_in(&app, &pool, &ws1, "op-1", "Priya Shah", Role::Operator).await;
    let reviewer = sign_in(&app, &pool, &ws1, "rev-1", "Daniel Okafor", Role::Reviewer).await;
    let tester = sign_in(&app, &pool, &ws1, "test-1", "Lena Fischer", Role::Tester).await;
    let participant = sign_in(
        &app,
        &pool,
        &ws1,
        "part-1",
        "Marco Alvarez",
        Role::Participant,
    )
    .await;
    let op2 = sign_in(&app, &pool, &ws2, "op-2", "Alex Mercer", Role::Operator).await;

    let today = today_utc().format("%Y-%m-%d").to_string();

    // Create two findings in workspace 1.
    let (_, b1) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "scope-v1",
            "source": "manual",
            "title": "Sampled vulnerability",
            "severity": "high",
            "foundAt": today,
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    let v1 = b1["vulnerability"]["id"].as_str().unwrap().to_owned();

    let (_, b2) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "scope-v2",
            "source": "manual",
            "title": "Unselected internal vulnerability",
            "severity": "critical",
            "foundAt": today,
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    let v2 = b2["vulnerability"]["id"].as_str().unwrap().to_owned();

    // Seed an open released audit engagement in ws1 with rev-1 on the audit team.
    let eng_id = "eng-vuln-sample-1";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, created_by_member_id,
              released_at, released_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 'SOC 2 Vulnerability Sample', DATE '2026-01-01', DATE '2026-12-31',
                 'op-1', statement_timestamp(), 'op-1', 'eng-req-1', $3)",
    )
    .bind(&ws1)
    .bind(eng_id)
    .bind([1u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'rev-1', true, 'op-1')",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();

    // Select ONLY v1 for this engagement.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{v1}/reviewer-selections"),
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "sel-v1",
            "engagementId": eng_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Reviewer sees ONLY v1 on list, with PersonRef.active stripped!
    let (status, rev_list) = call(&app, Method::GET, "/api/vulnerabilities", &reviewer, None).await;
    assert_eq!(status, StatusCode::OK);
    let rev_items = rev_list["vulnerabilities"].as_array().unwrap();
    assert_eq!(rev_items.len(), 1);
    assert_eq!(rev_items[0]["id"], v1);
    assert_eq!(rev_list["summary"]["total"], 1);
    assert!(rev_items[0]["owner"].get("active").is_none());

    // Reviewer reads v1 detail -> 200; reads unselected v2 -> 404 byte-identical to missing ID!
    let (status, rev_detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rev_detail["vulnerability"]["owner"].get("active").is_none());

    let (missing_status, missing_bytes) = raw_request(
        &app,
        Method::GET,
        "/api/vulnerabilities/999999999",
        Some(&reviewer),
        None,
    )
    .await;
    let (unselected_status, unselected_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v2}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(unselected_status, StatusCode::NOT_FOUND);
    assert_eq!(unselected_bytes, missing_bytes);

    // Cross-workspace operator gets 404 byte-identical to missing ID!
    let (op2_missing_status, op2_missing_bytes) = raw_request(
        &app,
        Method::GET,
        "/api/vulnerabilities/999999999",
        Some(&op2),
        None,
    )
    .await;
    let (cross_status, cross_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}"),
        Some(&op2),
        None,
    )
    .await;
    assert_eq!(op2_missing_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_bytes, op2_missing_bytes);

    // Participant and Tester get 403 role_not_allowed on vulnerability routes.
    for role_cookie in [&participant, &tester] {
        let (status, body) =
            call(&app, Method::GET, "/api/vulnerabilities", role_cookie, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) = call(
            &app,
            Method::GET,
            &format!("/api/vulnerabilities/{v1}"),
            role_cookie,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");
    }

    // Reviewer cannot read or edit policy or create findings.
    let (status, body) = call(
        &app,
        Method::GET,
        "/api/vulnerabilities/policy",
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    // Removing selection immediately hides v1 from reviewer.
    let (status, _) = call(
        &app,
        Method::DELETE,
        &format!("/api/vulnerabilities/{v1}/reviewer-selections/{eng_id}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, rev_after) =
        call(&app, Method::GET, "/api/vulnerabilities", &reviewer, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rev_after["vulnerabilities"].as_array().unwrap().len(), 0);

    // Re-selecting v1 then revoking eng_id while another open engagement keeps the reviewer's
    // session active hides v1 immediately (200 empty list and 404 detail); revoking the final
    // engagement ends the reviewer's session with 401 access_ended.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{v1}/reviewer-selections"),
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "sel-v1-again",
            "engagementId": eng_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let eng_open = "eng-vuln-keep-open";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, created_by_member_id,
              released_at, released_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 'Second Open Engagement', DATE '2026-01-01', DATE '2026-12-31',
                 'op-1', statement_timestamp(), 'op-1', 'eng-req-2', $3)",
    )
    .bind(&ws1)
    .bind(eng_open)
    .bind([2u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'rev-1', true, 'op-1')",
    )
    .bind(&ws1)
    .bind(eng_open)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE audit_engagements
         SET revoked_at = statement_timestamp(), revoked_by_member_id = 'op-1'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, rev_revoked) =
        call(&app, Method::GET, "/api/vulnerabilities", &reviewer, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rev_revoked["vulnerabilities"].as_array().unwrap().len(), 0);
    let (status, _) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    sqlx::query(
        "UPDATE audit_engagements
         SET revoked_at = statement_timestamp(), revoked_by_member_id = 'op-1'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws1)
    .bind(eng_open)
    .execute(&pool)
    .await
    .unwrap();
    let (status, ended) = call(&app, Method::GET, "/api/vulnerabilities", &reviewer, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(ended["error"], "access_ended");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn due_soon_window_and_cursor_pagination_work_consistently() {
    let pool = pool().await;
    let app_with_window = build_app(pool.clone(), Some(7));
    let app_no_window = build_app(pool.clone(), None);
    let workspace = access::random_token().unwrap();
    let op = sign_in(
        &app_with_window,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;

    // Create a finding due in 3 days (found 27 days ago under 30-day high policy).
    let today = today_utc();
    let due_in_3_found = today.checked_sub_days(Days::new(27)).unwrap();
    let (status, body) = call(
        &app_with_window,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "due-soon-1",
            "source": "manual",
            "title": "Due soon finding",
            "severity": "high",
            "foundAt": due_in_3_found.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["vulnerability"]["timeliness"], "due_soon");

    // Without DueSoonWindow configured, the same finding reads within_deadline.
    let id = body["vulnerability"]["id"].as_str().unwrap();
    let (status, no_win) = call(
        &app_no_window,
        Method::GET,
        &format!("/api/vulnerabilities/{id}"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(no_win["vulnerability"]["timeliness"], "within_deadline");

    // Import 31 findings to verify cursor pagination (PAGE_SIZE = 30 -> 30 + 2).
    let found_str = today.format("%Y-%m-%d").to_string();
    let mut csv = String::from("external_key,title,severity,found_at\n");
    for i in 1..=31 {
        csv.push_str(&format!("pg-{i:02},Paged finding {i},low,{found_str}\n"));
    }
    let (status, _) = call(
        &app_with_window,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "page-import-1",
            "source": "scanner_import",
            "scannerName": "pager-scan",
            "scanComplete": false,
            "csv": csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, page1) = call(
        &app_with_window,
        Method::GET,
        "/api/vulnerabilities",
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1["vulnerabilities"].as_array().unwrap().len(), 30);
    let cursor = page1["nextBefore"].as_str().unwrap();

    let (status, page2) = call(
        &app_with_window,
        Method::GET,
        &format!("/api/vulnerabilities?before={cursor}"),
        &op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["vulnerabilities"].as_array().unwrap().len(), 2);
    assert!(page2["nextBefore"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_never_receives_owner_active_on_list_or_detail() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws = access::random_token().unwrap();

    let op1 = sign_in(&app, &pool, &ws, "op-1", "Priya Shah", Role::Operator).await;
    let _op_owner = sign_in(
        &app,
        &pool,
        &ws,
        "op-owner",
        "Marco Alvarez",
        Role::Operator,
    )
    .await;
    let reviewer = sign_in(&app, &pool, &ws, "rev-1", "Daniel Okafor", Role::Reviewer).await;

    let today = today_utc().format("%Y-%m-%d").to_string();
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "owner-active-v1",
            "source": "manual",
            "title": "Reviewer ownerActive redaction check",
            "severity": "high",
            "foundAt": today,
            "ownerMemberId": "op-owner",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let vuln_id = created["vulnerability"]["id"].as_str().unwrap().to_owned();

    let eng_id = "eng-owner-active-1";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, created_by_member_id,
              released_at, released_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 'Audit Redaction Engagement', DATE '2026-01-01', DATE '2026-12-31',
                 'op-1', statement_timestamp(), 'op-1', 'eng-oa-req-1', $3)",
    )
    .bind(&ws)
    .bind(eng_id)
    .bind([9u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'rev-1', true, 'op-1')",
    )
    .bind(&ws)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{vuln_id}/reviewer-selections"),
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "sel-oa-1",
            "engagementId": eng_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // While owner is active: operator receives ownerActive=true, reviewer never receives ownerActive.
    let (status, op_list) = call(&app, Method::GET, "/api/vulnerabilities", &op1, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(op_list["vulnerabilities"][0]["ownerActive"], true);
    let (status, op_detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{vuln_id}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(op_detail["vulnerability"]["ownerActive"], true);

    let (status, rev_list) = call(&app, Method::GET, "/api/vulnerabilities", &reviewer, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(rev_list["vulnerabilities"][0].get("ownerActive").is_none());
    assert!(
        rev_list["vulnerabilities"][0]["owner"]
            .get("active")
            .is_none()
    );

    let (status, rev_detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{vuln_id}"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rev_detail["vulnerability"].get("ownerActive").is_none());
    assert!(rev_detail["vulnerability"]["owner"].get("active").is_none());

    // After owner is revoked: operator receives ownerActive=false, reviewer STILL never receives ownerActive.
    crate::members::codes::revoke(&pool, &ws, "op-owner")
        .await
        .unwrap();

    let (status, op_list_after) = call(&app, Method::GET, "/api/vulnerabilities", &op1, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(op_list_after["vulnerabilities"][0]["ownerActive"], false);
    let (status, op_detail_after) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{vuln_id}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(op_detail_after["vulnerability"]["ownerActive"], false);

    let (status, rev_list_after) =
        call(&app, Method::GET, "/api/vulnerabilities", &reviewer, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        rev_list_after["vulnerabilities"][0]
            .get("ownerActive")
            .is_none()
    );
    assert!(
        rev_list_after["vulnerabilities"][0]["owner"]
            .get("active")
            .is_none()
    );

    let (status, rev_detail_after) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{vuln_id}"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        rev_detail_after["vulnerability"]
            .get("ownerActive")
            .is_none()
    );
    assert!(
        rev_detail_after["vulnerability"]["owner"]
            .get("active")
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cvss_v4_178_char_vector_is_accepted_by_api_and_csv_import() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ws, "op-1", "Priya Shah", Role::Operator).await;

    let vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U/CR:H/IR:H/AR:H/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:S/MSI:S/MSA:S/S:P/AU:Y/R:I/V:C/RE:H/U:Amber";
    assert_eq!(vector.len(), 178);
    let today = today_utc().format("%Y-%m-%d").to_string();

    // Direct API create accepts 178-character CVSS v4.0 vector.
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "cvss-v4-full-1",
            "source": "manual",
            "title": "Full CVSS v4.0 vector manual finding",
            "severity": "critical",
            "severityScale": "cvss_v4",
            "cvssScore": 9.3,
            "cvssVector": vector,
            "foundAt": today,
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["vulnerability"]["cvssVector"], vector);

    // CSV import preview and apply also accept the 178-character CVSS v4.0 vector.
    let csv = format!(
        "external_key,title,severity,severity_scale,cvss_score,cvss_vector,found_at\nCVSS4-1,Full CVSS v4.0 vector CSV finding,critical,cvss_v4,9.3,{vector},{today}\n"
    );
    let (status, preview) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "trivy-v4",
            "scanComplete": false,
            "csv": csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["summary"]["errorCount"], 0);
    assert_eq!(preview["canApply"], true);

    let (status, applied) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "cvss-v4-import-1",
            "source": "scanner_import",
            "scannerName": "trivy-v4",
            "scanComplete": false,
            "csv": csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(applied["summary"]["createdCount"], 1);

    let (status, list) = call(&app, Method::GET, "/api/vulnerabilities", &op, None).await;
    assert_eq!(status, StatusCode::OK);
    let imported = list["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["externalKey"] == "CVSS4-1")
        .expect("imported CVSS v4 finding");
    assert_eq!(imported["cvssVector"], vector);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_reimport_preserves_omitted_columns_and_never_modifies_closed_findings() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws = access::random_token().unwrap();
    let op1 = sign_in(&app, &pool, &ws, "op-1", "Priya Shah", Role::Operator).await;
    let op2 = sign_in(&app, &pool, &ws, "op-2", "Marco Alvarez", Role::Operator).await;

    // Seed an active Program scope entry so we can enrich affectedScopeId.
    let (status, scope_resp) = call(
        &app,
        Method::POST,
        "/api/program/scope",
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "scope-reimport-1",
            "kind": "system",
            "name": "Checkout API",
            "description": "Payment service",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let scope_id_str = scope_resp["entry"]["id"].as_str().unwrap().to_owned();

    let today = today_utc();
    let today_str = today.format("%Y-%m-%d").to_string();
    let future_str = today
        .checked_add_days(Days::new(45))
        .unwrap()
        .format("%Y-%m-%d")
        .to_string();

    // 1. Import 4 minimal findings under default cvss_v3 policy.
    let minimal_csv = format!(
        "external_key,title,severity,found_at\n\
         ext-enrich,Enrichable scanner finding,high,{today_str}\n\
         ext-fixed,Already fixed finding,medium,{today_str}\n\
         ext-accepted,Already accepted finding,low,{today_str}\n\
         ext-fp,Already false positive finding,low,{today_str}\n"
    );
    let (status, applied) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "reimport-init-1",
            "source": "scanner_import",
            "scannerName": "grype-prod",
            "scanComplete": false,
            "csv": minimal_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(applied["summary"]["createdCount"], 4);

    let (_, list) = call(&app, Method::GET, "/api/vulnerabilities", &op1, None).await;
    let items = list["vulnerabilities"].as_array().unwrap();
    let id_of = |key: &str| {
        items.iter().find(|v| v["externalKey"] == key).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let id_enrich = id_of("ext-enrich");
    let id_fixed = id_of("ext-fixed");
    let id_accepted = id_of("ext-accepted");
    let id_fp = id_of("ext-fp");

    // 2. Enrich ext-enrich in the UI/API with optional fields.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id_enrich}"),
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "enrich-1",
            "title": "Enrichable scanner finding",
            "description": "Manually verified exploit path in checkout worker.",
            "affectedScopeId": scope_id_str,
            "ownerMemberId": "op-1",
            "severityScale": "cvss_v3",
            "cvssScore": 8.1,
            "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "references": ["CVE-2026-50001", "https://example.test/advisory/50001"],
            "status": "open",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 3. Change workspace default severity scale to cvss_v4.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "policy-scale-v4",
            "criticalDays": 30,
            "highDays": 30,
            "mediumDays": 90,
            "lowDays": 180,
            "defaultSeverityScale": "cvss_v4",
            "closeMissingOnCompleteScan": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 4. Close ext-fixed, accept ext-accepted, and confirm ext-fp as false_positive.
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id_fixed}/fix"),
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "fix-ext-fixed",
            "evidenceNote": "Patched dependency and verified clean build.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, acc_prop) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id_accepted}/acceptances"),
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "acc-prop-1",
            "reason": "Compensating WAF rule active until next release.",
            "expiresOn": future_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let acc_id = acc_prop["vulnerability"]["acceptance"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id_accepted}/acceptances/{acc_id}/decision"),
        &op2,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-2",
            "requestId": "acc-dec-1",
            "decision": "approved",
            "reason": "Verified compensating controls.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, fp_prop) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id_fp}/false-positive"),
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "fp-prop-1",
            "reason": "Vulnerable symbol is dead code excluded from release build.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let fp_id = fp_prop["vulnerability"]["falsePositiveProposal"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id_fp}/false-positive/{fp_id}/decision"),
        &op2,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-2",
            "requestId": "fp-dec-1",
            "decision": "confirmed",
            "reason": "Confirmed symbol is stripped from binary.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 5. Re-import minimal CSV for ext-enrich (missing optional columns) + mutated rows for closed findings.
    let reimport_csv = format!(
        "external_key,title,severity,found_at\n\
         ext-enrich,Enrichable scanner finding,high,{today_str}\n\
         ext-fixed,Scanner tried to rewrite fixed title,critical,{today_str}\n\
         ext-accepted,Scanner tried to rewrite accepted title,critical,{today_str}\n\
         ext-fp,Scanner tried to rewrite false positive title,critical,{today_str}\n"
    );
    let (status, preview) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "grype-prod",
            "scanComplete": false,
            "csv": reimport_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["summary"]["updatedCount"], 0);
    assert_eq!(preview["summary"]["unchangedCount"], 4);

    let (status, reapplied) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op1,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "reimport-apply-2",
            "source": "scanner_import",
            "scannerName": "grype-prod",
            "scanComplete": false,
            "csv": reimport_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(reapplied["summary"]["updatedCount"], 0);
    assert_eq!(reapplied["summary"]["unchangedCount"], 4);

    // Verify ext-enrich kept ALL manually enriched values AND kept cvss_v3.
    let (_, enriched) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id_enrich}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(
        enriched["vulnerability"]["description"],
        "Manually verified exploit path in checkout worker."
    );
    assert_eq!(enriched["vulnerability"]["affectedScopeId"], scope_id_str);
    assert_eq!(enriched["vulnerability"]["severityScale"], "cvss_v3");
    assert_eq!(enriched["vulnerability"]["cvssScore"], 8.1);
    assert_eq!(
        enriched["vulnerability"]["cvssVector"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    );
    assert_eq!(
        enriched["vulnerability"]["references"],
        json!(["CVE-2026-50001", "https://example.test/advisory/50001"])
    );

    // Verify closed findings were not mutated.
    let (_, fixed_after) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id_fixed}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(fixed_after["vulnerability"]["status"], "fixed");
    assert_eq!(
        fixed_after["vulnerability"]["title"],
        "Already fixed finding"
    );
    assert_eq!(fixed_after["vulnerability"]["severity"], "medium");

    let (_, accepted_after) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id_accepted}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(accepted_after["vulnerability"]["status"], "accepted");
    assert_eq!(
        accepted_after["vulnerability"]["title"],
        "Already accepted finding"
    );
    assert_eq!(accepted_after["vulnerability"]["severity"], "low");

    let (_, fp_after) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id_fp}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(fp_after["vulnerability"]["status"], "false_positive");
    assert_eq!(
        fp_after["vulnerability"]["title"],
        "Already false positive finding"
    );
    assert_eq!(fp_after["vulnerability"]["severity"], "low");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn clean_zero_row_complete_scan_closes_remaining_open_findings_when_enabled() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ws, "op-1", "Priya Shah", Role::Operator).await;
    let today_str = today_utc().format("%Y-%m-%d").to_string();

    // Seed two open findings from scanner trivy-clean.
    let initial_csv = format!(
        "external_key,title,severity,found_at\n\
         clean-1,First open scanner finding,high,{today_str}\n\
         clean-2,Second open scanner finding,medium,{today_str}\n"
    );
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "clean-init-1",
            "source": "scanner_import",
            "scannerName": "trivy-clean",
            "scanComplete": false,
            "csv": initial_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let header_only_csv = "external_key,title,severity,found_at\n";

    // Policy off -> complete zero-row scan closes nothing and cannot apply.
    let (status, preview_off) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "trivy-clean",
            "scanComplete": true,
            "csv": header_only_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview_off["summary"]["missingFromScanCount"], 2);
    assert_eq!(preview_off["summary"]["willCloseCount"], 0);
    assert_eq!(preview_off["canApply"], false);

    // Enable closeMissingOnCompleteScan in policy.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "policy-close-on",
            "criticalDays": 30,
            "highDays": 30,
            "mediumDays": 90,
            "lowDays": 180,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Incomplete zero-row scan still closes nothing and cannot apply.
    let (status, preview_incomplete) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "trivy-clean",
            "scanComplete": false,
            "csv": header_only_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview_incomplete["summary"]["willCloseCount"], 0);
    assert_eq!(preview_incomplete["canApply"], false);

    // Complete zero-row scan CAN apply and closes both open findings.
    let (status, preview_clean) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "trivy-clean",
            "scanComplete": true,
            "csv": header_only_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview_clean["summary"]["errorCount"], 0);
    assert_eq!(preview_clean["summary"]["missingFromScanCount"], 2);
    assert_eq!(preview_clean["summary"]["willCloseCount"], 2);
    assert_eq!(preview_clean["canApply"], true);

    let (status, applied_clean) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "clean-apply-1",
            "source": "scanner_import",
            "scannerName": "trivy-clean",
            "scanComplete": true,
            "csv": header_only_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(applied_clean["closeMissingApplied"], true);
    assert_eq!(applied_clean["summary"]["closedAsFixedCount"], 2);

    let (_, list_after) = call(&app, Method::GET, "/api/vulnerabilities", &op, None).await;
    let items = list_after["vulnerabilities"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|v| v["status"] == "fixed"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_accepts_days_above_3650_rejects_zero_and_prevents_due_date_overflow() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ws, "op-1", "Priya Shah", Role::Operator).await;

    // 0 and negative days are refused with 400 invalid_deadline_days.
    for (req_id, bad_days) in [("pol-zero", 0), ("pol-neg", -1)] {
        let (status, err) = call(
            &app,
            Method::POST,
            "/api/vulnerabilities/policy",
            &op,
            Some(json!({
                "workspaceId": ws,
                "memberId": "op-1",
                "requestId": req_id,
                "criticalDays": bad_days,
                "highDays": 30,
                "mediumDays": 90,
                "lowDays": 180,
                "defaultSeverityScale": "cvss_v3",
                "closeMissingOnCompleteScan": false,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"], "invalid_deadline_days");
    }

    // Positive whole numbers above 3650 are accepted (no arbitrary 3650 cap).
    let (status, policy_resp) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "pol-large",
            "criticalDays": 4_000_000,
            "highDays": 30,
            "mediumDays": 90,
            "lowDays": 5000,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy_resp["policy"]["lowDays"], 5000);
    assert_eq!(policy_resp["policy"]["criticalDays"], 4_000_000);

    // 5000 days computes a valid calendar due date cleanly.
    let today = today_utc();
    let expected_due = today.checked_add_days(Days::new(5000)).unwrap();
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "vuln-5000d",
            "source": "manual",
            "title": "Long-horizon low finding",
            "severity": "low",
            "foundAt": today.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["vulnerability"]["policyDaysAtRecording"], 5000);
    assert_eq!(
        created["vulnerability"]["dueDate"],
        expected_due.format("%Y-%m-%d").to_string()
    );

    // Calendar overflow beyond year 9999 returns 400 invalid_due_date instead of overflowing.
    let (status, err) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "vuln-overflow",
            "source": "manual",
            "title": "Due date overflow finding",
            "severity": "critical",
            "foundAt": today.format("%Y-%m-%d").to_string(),
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_due_date");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn history_cursor_pagination_and_reviewer_scoping_enforced() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws1 = access::random_token().unwrap();
    let ws2 = access::random_token().unwrap();

    let op1 = sign_in(&app, &pool, &ws1, "op-1", "Priya Shah", Role::Operator).await;
    let reviewer = sign_in(&app, &pool, &ws1, "rev-1", "Daniel Okafor", Role::Reviewer).await;
    let op2 = sign_in(&app, &pool, &ws2, "op-2", "Alex Mercer", Role::Operator).await;

    let today_str = today_utc().format("%Y-%m-%d").to_string();
    let (status, created1) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "hist-v1",
            "source": "manual",
            "title": "Finding with paged history",
            "severity": "high",
            "foundAt": today_str,
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let v1 = created1["vulnerability"]["id"].as_str().unwrap().to_owned();

    let (status, created2) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "hist-v2",
            "source": "manual",
            "title": "Unselected finding for history test",
            "severity": "medium",
            "foundAt": today_str,
            "ownerMemberId": "op-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let v2 = created2["vulnerability"]["id"].as_str().unwrap().to_owned();

    // Seed an open engagement and select ONLY v1 (this also adds 1 history entry).
    let eng_id = "eng-vuln-hist-1";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, created_by_member_id,
              released_at, released_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 'History Paging Audit', DATE '2026-01-01', DATE '2026-12-31',
                 'op-1', statement_timestamp(), 'op-1', 'eng-hist-req-1', $3)",
    )
    .bind(&ws1)
    .bind(eng_id)
    .bind([3u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'rev-1', true, 'op-1')",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{v1}/reviewer-selections"),
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "sel-hist-v1",
            "engagementId": eng_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Record 34 updates so v1 has 36 history entries total (1 created + 1 selected + 34 updated).
    for i in 1..=34 {
        let (status, _) = call(
            &app,
            Method::POST,
            &format!("/api/vulnerabilities/{v1}"),
            &op1,
            Some(json!({
                "workspaceId": ws1,
                "memberId": "op-1",
                "requestId": format!("hist-upd-{i:02}"),
                "title": format!("Finding with paged history rev {i}"),
                "description": "",
                "ownerMemberId": "op-1",
                "severityScale": "cvss_v3",
                "status": "open",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Detail returns the first 30 history entries and a historyNextBefore cursor.
    let (status, detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page1 = detail["history"].as_array().unwrap();
    assert_eq!(page1.len(), 30);
    let cursor = detail["historyNextBefore"].as_str().unwrap().to_owned();
    assert_eq!(cursor, page1[29]["id"].as_str().unwrap());

    // History route with cursor returns remaining 6 entries and nextBefore = null.
    let (status, page2_resp) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}/history?before={cursor}"),
        &op1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page2 = page2_resp["history"].as_array().unwrap();
    assert_eq!(page2.len(), 6);
    assert!(page2_resp["nextBefore"].is_null());

    // All 36 IDs across both pages are strictly descending.
    let all_ids: Vec<i64> = page1
        .iter()
        .chain(page2.iter())
        .map(|entry| entry["id"].as_str().unwrap().parse::<i64>().unwrap())
        .collect();
    assert_eq!(all_ids.len(), 36);
    assert!(all_ids.windows(2).all(|pair| pair[0] > pair[1]));

    // Malformed before cursor returns 400 invalid_cursor.
    let (status, bad_cursor) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}/history?before=bad-cursor"),
        &op1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_cursor["error"], "invalid_cursor");

    // Reviewer can paginate selected v1's history with actor.active omitted.
    let (status, rev_page1) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}/history"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rev_entries = rev_page1["history"].as_array().unwrap();
    assert_eq!(rev_entries.len(), 30);
    assert!(
        rev_entries
            .iter()
            .all(|e| e["actor"].get("active").is_none())
    );
    let rev_cursor = rev_page1["nextBefore"].as_str().unwrap();
    let (status, rev_page2) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}/history?before={rev_cursor}"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rev_page2["history"].as_array().unwrap().len(), 6);
    assert!(rev_page2["nextBefore"].is_null());

    // Unselected v2 for reviewer and cross-workspace v1 for op2 return byte-identical 404s.
    let (rev_missing_status, rev_missing_bytes) = raw_request(
        &app,
        Method::GET,
        "/api/vulnerabilities/999999999/history",
        Some(&reviewer),
        None,
    )
    .await;
    let (rev_unselected_status, rev_unselected_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v2}/history"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_missing_status, StatusCode::NOT_FOUND);
    assert_eq!(rev_unselected_status, StatusCode::NOT_FOUND);
    assert_eq!(rev_unselected_bytes, rev_missing_bytes);

    let (op2_missing_status, op2_missing_bytes) = raw_request(
        &app,
        Method::GET,
        "/api/vulnerabilities/999999999/history",
        Some(&op2),
        None,
    )
    .await;
    let (op2_cross_status, op2_cross_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{v1}/history"),
        Some(&op2),
        None,
    )
    .await;
    assert_eq!(op2_missing_status, StatusCode::NOT_FOUND);
    assert_eq!(op2_cross_status, StatusCode::NOT_FOUND);
    assert_eq!(op2_cross_bytes, op2_missing_bytes);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_catches_unicode_case_duplicate_external_keys() {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let ws = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ws, "op-1", "Priya Shah", Role::Operator).await;
    let today_str = today_utc().format("%Y-%m-%d").to_string();

    // Preview catches Unicode case collision ('É-1' vs 'é-1') as a row error instead of 500 on apply.
    let dup_csv = format!(
        "external_key,title,severity,found_at\n\
         É-1,First Unicode finding,high,{today_str}\n\
         é-1,Second Unicode finding colliding in lowercase,high,{today_str}\n"
    );
    let (status, preview) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "unicode-scan",
            "scanComplete": false,
            "csv": dup_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["canApply"], false);
    assert_eq!(preview["summary"]["errorCount"], 1);
    assert_eq!(preview["rows"][1]["action"], "error");

    let (status, err) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "unicode-dup-apply",
            "source": "scanner_import",
            "scannerName": "unicode-scan",
            "scanComplete": false,
            "csv": dup_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_csv_rows");

    // Importing 'É-1' and re-importing 'é-1' matches the existing finding and does not mark it missing.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "unicode-pol-1",
            "criticalDays": 30,
            "highDays": 30,
            "mediumDays": 90,
            "lowDays": 180,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let first_csv = format!(
        "external_key,title,severity,found_at\n\
         É-1,Unicode finding,high,{today_str}\n"
    );
    let (status, applied) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "requestId": "unicode-apply-1",
            "source": "scanner_import",
            "scannerName": "unicode-scan",
            "scanComplete": false,
            "csv": first_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(applied["summary"]["createdCount"], 1);

    let reimport_csv = format!(
        "external_key,title,severity,found_at\n\
         é-1,Unicode finding,high,{today_str}\n"
    );
    let (status, preview_reimport) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/import/preview",
        &op,
        Some(json!({
            "workspaceId": ws,
            "memberId": "op-1",
            "source": "scanner_import",
            "scannerName": "unicode-scan",
            "scanComplete": true,
            "csv": reimport_csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview_reimport["summary"]["unchangedCount"], 1);
    assert_eq!(preview_reimport["summary"]["updatedCount"], 0);
    assert_eq!(preview_reimport["summary"]["missingFromScanCount"], 0);
    assert_eq!(preview_reimport["summary"]["willCloseCount"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vulnerability_owner_changes_on_its_own_without_overwriting_newer_edits() {
    let pool = pool().await;
    let app = build_app(pool.clone(), Some(7));
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();

    let alice = sign_in(&app, &pool, &ws, "alice", "Alice Chen", Role::Operator).await;
    let bob = sign_in(&app, &pool, &ws, "bob", "Bob Patel", Role::Operator).await;
    let _carol = sign_in(&app, &pool, &ws, "carol", "Carol Diaz", Role::Operator).await;
    let reviewer = sign_in(&app, &pool, &ws, "reviewer", "Rev One", Role::Reviewer).await;
    let tester = sign_in(&app, &pool, &ws, "tester", "Test One", Role::Tester).await;
    let participant = sign_in(&app, &pool, &ws, "staff", "Staff One", Role::Participant).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_ws,
        "foreign",
        "Foreign Op",
        Role::Operator,
    )
    .await;

    let found_at = today_utc().format("%Y-%m-%d").to_string();
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &alice,
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-create-1",
            "source": "manual",
            "title": "Original TLS finding",
            "description": "Original description.",
            "severity": "high",
            "foundAt": found_at,
            "ownerMemberId": "alice",
            "references": ["CVE-2026-10001"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["vulnerability"]["id"].as_str().unwrap().to_owned();

    let (status, foreign_created) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities",
        &foreign,
        Some(json!({
            "workspaceId": other_ws,
            "memberId": "foreign",
            "requestId": "vuln-owner-foreign-1",
            "source": "manual",
            "title": "Foreign finding",
            "severity": "low",
            "foundAt": found_at,
            "ownerMemberId": "foreign",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_created}");
    let foreign_id = foreign_created["vulnerability"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Colleague Bob edits title, description, references and status after Alice loaded the list.
    let (status, edited) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id}"),
        &bob,
        Some(json!({
            "workspaceId": ws,
            "memberId": "bob",
            "requestId": "vuln-owner-colleague-edit",
            "title": "Newer colleague title",
            "description": "Updated root cause and mitigation details.",
            "ownerMemberId": "alice",
            "severityScale": "cvss_v3",
            "cvssScore": 8.4,
            "references": ["CVE-2026-10001", "CVE-2026-10002"],
            "status": "in_progress",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");

    let owner_path = format!("/api/vulnerabilities/{id}/owner");

    // Sending editable fields on the owner endpoint is refused (deny_unknown_fields).
    let (status, _) = call(
        &app,
        Method::POST,
        &owner_path,
        &alice,
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-extra",
            "ownerMemberId": "bob",
            "title": "Original TLS finding",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Wrong roles get 403 role_not_allowed.
    for (member, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("staff", &participant),
    ] {
        let (status, body) = call(
            &app,
            Method::POST,
            &owner_path,
            cookie,
            Some(json!({
                "workspaceId": ws,
                "memberId": member,
                "requestId": "vuln-owner-wrong-role",
                "ownerMemberId": "bob",
            })),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
        );
    }

    // Foreign workspace vulnerability returns byte-identical 404 as a missing vulnerability.
    let missing_raw = raw_request(
        &app,
        Method::POST,
        "/api/vulnerabilities/999999999/owner",
        Some(&alice),
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-missing",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    let foreign_raw = raw_request(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{foreign_id}/owner"),
        Some(&alice),
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-foreign",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(missing_raw.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_raw, missing_raw);

    // Non-operator target owner is refused with 404.
    let (status, _) = call(
        &app,
        Method::POST,
        &owner_path,
        &alice,
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-non-op",
            "ownerMemberId": "reviewer",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Alice changes only the owner to Bob: Bob's newer edits all survive untouched.
    let change_body = json!({
        "workspaceId": ws,
        "memberId": "alice",
        "requestId": "vuln-owner-change-1",
        "ownerMemberId": "bob",
    });
    let (status, reassigned) = call(
        &app,
        Method::POST,
        &owner_path,
        &alice,
        Some(change_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["vulnerability"]["ownerMemberId"], "bob");
    assert_eq!(
        reassigned["vulnerability"]["title"],
        "Newer colleague title"
    );
    assert_eq!(
        reassigned["vulnerability"]["description"],
        "Updated root cause and mitigation details."
    );
    assert_eq!(
        reassigned["vulnerability"]["references"],
        json!(["CVE-2026-10001", "CVE-2026-10002"])
    );
    assert_eq!(reassigned["vulnerability"]["status"], "in_progress");
    assert_eq!(reassigned["vulnerability"]["cvssScore"], 8.4);

    // History records the owner change naming Alice as actor, and Activity records vulnerability_updated.
    let (status, detail) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let history = detail["history"].as_array().unwrap();
    assert_eq!(history[0]["kind"], "updated");
    assert_eq!(history[0]["summary"], "Changed owner.");
    assert_eq!(history[0]["actorMemberId"], "alice");
    let history_count_before = history.len();

    let (status, activity) = call(&app, Method::GET, "/api/workspace/activity", &alice, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let updated_events: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "vulnerability_updated" && event["memberId"] == "alice")
        .collect();
    assert_eq!(updated_events.len(), 1, "{activity}");

    // Exact retry replays 200 without adding another history entry or Activity event.
    let (status, replayed) = call(&app, Method::POST, &owner_path, &alice, Some(change_body)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["vulnerability"]["ownerMemberId"], "bob");
    let (status, detail_after) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        detail_after["history"].as_array().unwrap().len(),
        history_count_before
    );

    // Reusing the request ID for a different owner returns 409 request_id_reused.
    let (status, reused) = call(
        &app,
        Method::POST,
        &owner_path,
        &alice,
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-change-1",
            "ownerMemberId": "carol",
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Setting the already-current owner with a fresh request ID is a 200 no-op.
    let (status, noop) = call(
        &app,
        Method::POST,
        &owner_path,
        &alice,
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-noop",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{noop}");
    let (status, detail_noop) = call(
        &app,
        Method::GET,
        &format!("/api/vulnerabilities/{id}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        detail_noop["history"].as_array().unwrap().len(),
        history_count_before
    );

    // Closing the vulnerability causes a subsequent owner change to return 409 vulnerability_not_open.
    let (status, fixed) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{id}/fix"),
        &bob,
        Some(json!({
            "workspaceId": ws,
            "memberId": "bob",
            "requestId": "vuln-owner-fix",
            "evidenceNote": "Patched OpenSSL and restarted ingress.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    let (status, closed_err) = call(
        &app,
        Method::POST,
        &owner_path,
        &alice,
        Some(json!({
            "workspaceId": ws,
            "memberId": "alice",
            "requestId": "vuln-owner-after-fix",
            "ownerMemberId": "carol",
        })),
    )
    .await;
    assert_eq!(
        (status, closed_err),
        (
            StatusCode::CONFLICT,
            json!({"error": "vulnerability_not_open"})
        )
    );
}
