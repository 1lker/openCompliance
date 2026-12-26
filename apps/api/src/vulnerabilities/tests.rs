use std::{io::Write, path::Path};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    exploited::{self, Origin},
    likelihood::{self, Scores},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    config::DueSoonWindow,
    control_register::tests::export_csv,
    vulnerabilities::constants::{
        DEFAULT_CRITICAL_DAYS, DEFAULT_HIGH_DAYS, DEFAULT_LOW_DAYS, DEFAULT_MEDIUM_DAYS,
    },
};

mod bulk;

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

    // An edit names the version it was made on: without one, or on an older one, nothing is saved.
    let edit_path = format!("/api/vulnerabilities/{vuln_id}");
    let mut edit = json!({
        "workspaceId": workspace,
        "memberId": "op-a",
        "requestId": "vuln-edit-1",
        "title": "JWT signature bypass, confirmed",
        "ownerMemberId": "op-a",
        "severityScale": "cvss_v4",
        "references": ["https://advisory.example/pt-01", "cve-2026-1001"],
        "status": "open",
    });
    let (status, err) = call(&app, Method::POST, &edit_path, &op, Some(edit.clone())).await;
    assert_eq!(
        (status, err["error"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("expected_updated_at_required")
        )
    );
    edit["expectedUpdatedAt"] = created["vulnerability"]["updatedAt"].clone();
    let (status, _) = call(&app, Method::POST, &edit_path, &op, Some(edit.clone())).await;
    assert_eq!(status, StatusCode::OK);
    edit["requestId"] = json!("vuln-edit-2");
    edit["title"] = json!("Written over a colleague");
    let (status, err) = call(&app, Method::POST, &edit_path, &op, Some(edit)).await;
    assert_eq!(
        (status, err["error"].as_str()),
        (StatusCode::CONFLICT, Some("revision_changed"))
    );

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

    known_exploitation_is_shown_and_moves_nothing(&app, &pool, &op, &detail["vulnerability"]).await;
}

/// `before` names CVE-2026-1001 in its references; the workspace's other vulnerability names none.
async fn known_exploitation_is_shown_and_moves_nothing(
    app: &Router,
    pool: &PgPool,
    op: &str,
    before: &Value,
) {
    let catalogue = |count: usize, released: chrono::DateTime<Utc>, cves: &[&str]| {
        let entries: Vec<Value> = cves
            .iter()
            .map(|cve| json!({ "cveID": cve, "dateAdded": "2026-03-12" }))
            .collect();
        let file = json!({ "dateReleased": released, "count": count, "vulnerabilities": entries });
        exploited::Catalogue::parse(file.to_string().as_bytes())
    };
    let now = Utc::now();
    assert!(catalogue(2, now, &["CVE-2026-1001"]).is_none(), "cut short");
    assert!(
        catalogue(1, now, &["CVE-2026-1001 "]).is_none(),
        "not a CVE"
    );
    let twice = ["CVE-2026-1001", "CVE-2026-1001"];
    assert!(catalogue(2, now, &twice).is_none(), "one CVE twice");
    // A release with a damaged list would only log an error at start.
    assert!(exploited::shipped().is_some());

    assert_eq!(before["cveIds"], json!(["CVE-2026-1001"]));
    let mut connection = pool.acquire().await.unwrap();
    // Neither an older list nor a newer one that shrank to half online takes the place of the
    // first. A release may ship the shorter list.
    let newer = now + chrono::Duration::milliseconds(1);
    for (released, cves, origin, is_taken) in [
        (
            now,
            &["CVE-2026-1001", "CVE-2026-1003"][..],
            Origin::Online,
            true,
        ),
        (
            now - Days::new(1),
            &["CVE-2026-1002", "CVE-2026-1003"],
            Origin::Online,
            true,
        ),
        (newer, &["CVE-2026-1003"], Origin::Online, false),
        (newer, &["CVE-2026-1001"], Origin::Release, true),
    ] {
        let list = catalogue(cves.len(), released, cves).unwrap();
        let stored = exploited::store(&mut connection, &list, origin)
            .await
            .unwrap();
        assert_eq!(stored, is_taken);
    }

    let list = async |query: &str| {
        let path = format!("/api/vulnerabilities?{query}");
        let (status, body) = call(app, Method::GET, &path, op, None).await;
        assert_eq!(status, StatusCode::OK);
        body
    };
    let listed = list("exploited=true").await;
    assert_eq!(listed["vulnerabilities"].as_array().unwrap().len(), 1);
    assert_eq!(listed["summary"]["openExploited"], 1);
    assert_eq!(listed["exploitedList"]["isOld"], false);
    let after = &listed["vulnerabilities"][0];
    assert_eq!(
        after["knownExploited"],
        json!([{ "cveId": "CVE-2026-1001", "addedOn": "2026-03-12" }])
    );
    for kept in ["id", "severity", "dueDate", "updatedAt"] {
        assert_eq!(after[kept], before[kept], "{kept}");
    }
    // The other vulnerability names no CVE, so nothing says that it is not listed.
    let not_listed = list("exploited=false").await;
    assert_eq!(not_listed["vulnerabilities"], json!([]));
    // The newer record comes first in the default order.
    let sorted = list("sort=exploited_first").await;
    assert_eq!(sorted["vulnerabilities"][0]["id"], before["id"]);

    // EPSS scores follow the same rules, and a CVE without one never reads as a score of zero.
    let scores = |scored: chrono::DateTime<Utc>, rows: &str| {
        let date = scored.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let file = format!("#model_version:v1,score_date:{date}\ncve,epss,percentile\n{rows}");
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(file.as_bytes()).unwrap();
        packed.finish().unwrap()
    };
    let one = "CVE-2026-1001,0.25,0.9\n";
    let whole = scores(now, one);
    assert!(Scores::parse(&whole[..whole.len() - 9]).is_none(), "cut");
    assert!(Scores::parse(&scores(now, &one.repeat(2))).is_none());
    assert!(Scores::parse(&scores(now, "CVE-2026-1001,1.2,1\n")).is_none());
    assert!(likelihood::shipped().is_some());
    let other_two = "CVE-2026-1002,0,0\nCVE-2026-1003,0.5,1\n";
    for (scored, rows, origin, is_taken, expected) in [
        (now, other_two, Origin::Release, true, None),
        (newer, one, Origin::Online, false, None),
        (newer, one, Origin::Release, true, Some(0.25)),
        (now, other_two, Origin::Release, true, Some(0.25)),
    ] {
        let offered = Scores::parse(&scores(scored, rows)).unwrap();
        let stored = likelihood::store(&mut connection, &offered, origin)
            .await
            .unwrap();
        assert_eq!(stored, is_taken);
        let page = list("sort=likelihood_first").await;
        assert_eq!(page["likelihoodList"]["isOld"], false);
        let found = page["vulnerabilities"].as_array().unwrap();
        let named = found
            .iter()
            .find(|item| item["id"] == before["id"])
            .unwrap();
        assert_eq!(named["exploitLikelihood"]["probability"].as_f64(), expected);
        assert_eq!(named["dueDate"], before["dueDate"]);
        if expected.is_some() {
            assert_eq!(found[0]["id"], before["id"]);
        }
    }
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

    // A downloaded file holds the filtered list and is a file the import reads, owners by name.
    let exported = "/api/vulnerabilities/export?separator=semicolon";
    let some = export_csv(&app, &format!("{exported}&status=fixed"), &op).await;
    assert_eq!(some.lines().count(), 2, "{some}");
    let all = export_csv(&app, exported, &op).await;
    assert!(all.contains(";Priya Shah;"), "{all}");
    let (status, reread) = call(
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
            "csv": all,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(reread["canApply"], true, "{reread}");
    assert_eq!(reread["summary"]["newCount"], 0, "{reread}");
    assert_eq!(reread["summary"]["missingFromScanCount"], 0, "{reread}");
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
    let file = export_csv(&app, "/api/vulnerabilities/export", &reviewer).await;
    assert_eq!(file.lines().count(), 2, "{file}");
    assert!(file.contains(rev_items[0]["title"].as_str().unwrap()));

    // An engagement of another team selects v1 too, and v1 is closed with a document that no
    // engagement selects.
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, created_by_member_id,
              released_at, released_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-other-team', 'Other team engagement', DATE '2026-01-01',
                 DATE '2026-12-31', 'op-1', statement_timestamp(), 'op-1', 'eng-req-other', $2)",
    )
    .bind(&ws1)
    .bind([3u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let selections = format!("/api/vulnerabilities/{v1}/reviewer-selections");
    let (status, _) = call(
        &app,
        Method::POST,
        &selections,
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "sel-other",
            "engagementId": "eng-other-team",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let document: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Unselected closure report', 'internal', 'op-1', 'op-1', 'closure-doc')
         RETURNING id",
    )
    .bind(&ws1)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, fixed) = call(
        &app,
        Method::POST,
        &format!("/api/vulnerabilities/{v1}/fix"),
        &op1,
        Some(json!({
            "workspaceId": ws1,
            "memberId": "op-1",
            "requestId": "fix-v1",
            "evidenceNote": "Library replaced.",
            "evidenceDocumentId": document.to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(
        fixed["vulnerability"]["closureEvidenceDocumentTitle"],
        "Unselected closure report"
    );
    let v1_path = format!("/api/vulnerabilities/{v1}");
    let v1_history = format!("{v1_path}/history");
    for path in ["/api/vulnerabilities", &v1_path, &v1_history] {
        let (status, bytes) = raw_request(&app, Method::GET, path, Some(&reviewer), None).await;
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(status, StatusCode::OK, "{text}");
        for unselected in ["Other team engagement", "Unselected closure report"] {
            assert!(!text.contains(unselected), "{path}: {text}");
        }
    }
    let (_, operator_history) = call(&app, Method::GET, &v1_history, &op1, None).await;
    assert_eq!(operator_history["history"].as_array().unwrap().len(), 4);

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
