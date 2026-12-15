//! Qualys VMDR router and database integration tests against a disposable PostgreSQL database
//! and synthetic local Qualys VM API v2 XML server. No test calls a live Qualys subscription.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, QualysPlatform, Trigger, claim_due, deadline,
    rules::{
        CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_HOSTS, Outcome, Receipt, SCAN_WINDOW_DAYS, SCANNED_RULE,
        SLA_RULE,
    },
    run,
    test_support::{
        FakeQualysVmdr, HOST_API_ID, HOST_PAGE2_ID, HOST_WEB_ID, PASSWORD, UNKNOWN_XML_SENTINEL,
        USERNAME, UV_CRIT_IGNORED, UV_HIGH_DISABLED, UV_LOW_CLEAN, credential_files,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{Provider, portable},
    control_register::starter_controls::library,
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post, sign_in},
    },
    workspace_activity,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ROUTER_ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn put(deployment: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = deployment
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn request_raw(
    deployment: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            builder = builder
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = deployment
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn export_check(
    deployment: &Router,
    cookie: &str,
    workspace: &str,
    check_id: &str,
) -> (Vec<u8>, String) {
    let response = deployment
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (bytes, digest)
}

async fn recorded_qualys_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM qualys_vmdr_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM qualys_vmdr_check_schedules
                 WHERE workspace_id = $1 AND lease_until IS NOT NULL",
                workspace,
            )
            .await
                == 0
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the Qualys VMDR run did not record");
}

async fn configure_qualys_settings(deployment: &Router, cookie: &str) {
    for (rule_id, key, value) in [
        (
            SCANNED_RULE.id,
            SCAN_WINDOW_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
        ),
        (
            SLA_RULE.id,
            SCAN_WINDOW_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
        ),
        (
            SLA_RULE.id,
            CRITICAL_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
        ),
        (
            SLA_RULE.id,
            HIGH_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 30 } }),
        ),
    ] {
        let (status, body) = put(
            deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            cookie,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {body}");
    }
}

fn assert_no_secret_leak(label: &str, text: &str, user_path: &str, pass_path: &str) {
    for (name, sentinel) in [
        ("Qualys username", USERNAME),
        ("Qualys password", PASSWORD),
        ("raw XML results sentinel", UNKNOWN_XML_SENTINEL),
        ("username file path", user_path),
        ("password file path", pass_path),
    ] {
        assert!(!text.contains(sentinel), "{label} leaked {name}: {text}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn qualys_vmdr_role_boundaries_and_cross_workspace_isolation() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let fake = FakeQualysVmdr::start().await;
    let (_dir, user_path, pass_path) = credential_files();
    let user_path_str = user_path.to_str().unwrap().to_owned();
    let pass_path_str = pass_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let unconfigured = app(&pool, None);

    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(
        &pool,
        &deployment,
        &workspace,
        "participant",
        Role::Participant,
    )
    .await;
    let other_operator = sign_in(&pool, &deployment, &other_workspace, "sam", Role::Operator).await;

    // 1. Unauthenticated requests get 401 on all three Qualys VMDR routes.
    for (method, path, body) in [
        (Method::GET, "/api/connectors/qualys-vmdr", None),
        (
            Method::POST,
            "/api/connectors/qualys-vmdr/runs",
            Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
        ),
        (
            Method::POST,
            "/api/connectors/qualys-vmdr/schedule",
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": true,
            })),
        ),
    ] {
        let (status, _) = request_raw(&deployment, method.clone(), path, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    // 2. Non-operator roles get 403 role_not_allowed on all three Qualys VMDR routes.
    for (role_name, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, read_body) = get(&deployment, "/api/connectors/qualys-vmdr", cookie).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} GET: {read_body}"
        );
        assert_eq!(read_body["error"], "role_not_allowed");

        let (status, run_body) = post(
            &deployment,
            "/api/connectors/qualys-vmdr/runs",
            cookie,
            json!({ "workspaceId": workspace, "memberId": role_name }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} POST /runs: {run_body}"
        );
        assert_eq!(run_body["error"], "role_not_allowed");

        let (status, sched_body) = post(
            &deployment,
            "/api/connectors/qualys-vmdr/schedule",
            cookie,
            json!({
                "workspaceId": workspace,
                "memberId": role_name,
                "intervalHours": 24,
                "enabled": false,
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} POST /schedule: {sched_body}"
        );
        assert_eq!(sched_body["error"], "role_not_allowed");
    }

    // 3. Wrong member ID gets 403 permission_denied.
    let (status, wrong_member) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "someone-else" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{wrong_member}");
    assert_eq!(wrong_member["error"], "permission_denied");

    // 4. Cross-workspace GET reads byte-identically to an unconfigured deployment.
    let (status_a, read_bytes_a) = request_raw(
        &deployment,
        Method::GET,
        "/api/connectors/qualys-vmdr",
        Some(&other_operator),
        None,
    )
    .await;
    let (status_b, read_bytes_b) = request_raw(
        &unconfigured,
        Method::GET,
        "/api/connectors/qualys-vmdr",
        Some(&other_operator),
        None,
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(read_bytes_a, read_bytes_b);
    let other_read: Value = serde_json::from_slice(&read_bytes_a).unwrap();
    assert_eq!(other_read["configured"], false);
    assert_eq!(other_read["platform"], Value::Null);
    assert_eq!(other_read["scopeId"], Value::Null);
    assert_eq!(other_read["credentialSource"], Value::Null);
    assert_eq!(other_read["latestRun"], Value::Null);
    let other_text = String::from_utf8_lossy(&read_bytes_a);
    assert!(!other_text.contains(&workspace));
    assert_no_secret_leak(
        "cross-workspace GET",
        &other_text,
        &user_path_str,
        &pass_path_str,
    );

    // 5. Cross-workspace POST /runs, POST /schedule, and inventory disconnect return byte-identical
    //    404 to unconfigured.
    for (path, payload) in [
        (
            "/api/connectors/qualys-vmdr/runs",
            json!({ "workspaceId": other_workspace, "memberId": "sam" }),
        ),
        (
            "/api/connectors/qualys-vmdr/schedule",
            json!({
                "workspaceId": other_workspace,
                "memberId": "sam",
                "intervalHours": 24,
                "enabled": true,
            }),
        ),
        (
            "/api/connectors/inventory/qualys_vmdr/disconnect",
            json!({}),
        ),
    ] {
        let (status_a, bytes_a) = request_raw(
            &deployment,
            Method::POST,
            path,
            Some(&other_operator),
            Some(payload.clone()),
        )
        .await;
        let (status_b, bytes_b) = request_raw(
            &unconfigured,
            Method::POST,
            path,
            Some(&other_operator),
            Some(payload),
        )
        .await;
        assert_eq!(status_a, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(status_b, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(bytes_a, bytes_b, "{path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn qualys_vmdr_end_to_end_fixtures_pagination_offline_replay_and_zero_secret_leakage() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeQualysVmdr::start().await;
    fake.scanned_and_clean();

    let (_dir, user_path, pass_path) = credential_files();
    let user_path_str = user_path.to_str().unwrap().to_owned();
    let pass_path_str = pass_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Verify starter control library version >= 66 and direct requirements on both rules.
    let shipped = library::shipped().expect("shipped starter library");
    assert!(shipped.version >= 66, "got version {}", shipped.version);

    for rule_id in [SCANNED_RULE.id, SLA_RULE.id] {
        let (status, detail) = get(
            &deployment,
            &format!("/api/test-catalog/{rule_id}"),
            &operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}: {detail}");
        let starter_ids: Vec<&str> = detail["starterControls"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["entryId"].as_str())
            .collect();
        assert!(
            starter_ids.contains(&"vulnerability-management"),
            "{rule_id}: {starter_ids:?}"
        );
        let reqs: Vec<&str> = detail["entry"]["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["identifier"].as_str())
            .collect();
        for expected in [
            "CC7.1",
            "A.8.8",
            "CIR-6.10.1",
            "RTS-1774-ART-10",
            "RTS-1774-ART-34",
        ] {
            assert!(
                reqs.contains(&expected),
                "{rule_id} missing {expected}: {reqs:?}"
            );
        }
    }

    // Invalid operator settings rejected with 400.
    for (rule_id, key, bad) in [
        (
            SCANNED_RULE.id,
            SCAN_WINDOW_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 0 } }),
        ),
        (
            SLA_RULE.id,
            CRITICAL_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 0 } }),
        ),
        (
            SCANNED_RULE.id,
            IN_SCOPE_HOSTS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["bad\nhost"] } }),
        ),
    ] {
        let (status, _) = put(
            &deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            &operator,
            bad,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rule_id}/{key}");
    }

    configure_qualys_settings(&deployment, &operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Scanned & clean -> both rules pass, findings synced under "Qualys VMDR", closure date
    //    recorded, offline Receipt::replay() and portable Bundle::replay_judged match, tamper fails.
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(accepted["running"], true);
    recorded_qualys_runs(&pool, &workspace, 1).await;

    let (status, clean) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{clean}");
    assert_eq!(clean["configured"], true);
    assert_eq!(clean["platform"], "US1");
    assert_eq!(clean["scopeId"], "US1");
    assert_eq!(
        clean["credentialSource"],
        "Qualys VMDR Reader API username and password files"
    );
    assert_eq!(clean["health"], "verified");
    assert_eq!(clean["latestRun"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["complete"], true);
    assert_eq!(clean["latestRun"]["scanned"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["scanned"]["inScopeHosts"], 2);
    assert_eq!(clean["latestRun"]["scanned"]["scannedRecent"], 2);
    assert_eq!(clean["latestRun"]["sla"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["sla"]["fixedCount"], 1);
    assert!(clean["latestRun"]["sla"]["latestClosureAt"].is_string());
    assert_eq!(clean["permissions"][0]["granted"], true);
    let web_host = clean["latestRun"]["scanned"]["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|host| host["id"] == HOST_WEB_ID)
        .expect("prod-web-01 host");
    assert_eq!(web_host["scanStatus"], "recent");
    assert_eq!(web_host["fixedCount"], 1);
    assert!(web_host["latestClosureAt"].is_string(), "{web_host}");
    assert!(
        clean["latestRun"]["scanned"]["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|host| host["id"] == HOST_API_ID),
        "expected prod-api-01 host"
    );
    assert_no_secret_leak(
        "clean GET response",
        &clean.to_string(),
        &user_path_str,
        &pass_path_str,
    );

    // Vulnerabilities register received the open Confirmed finding under "Qualys VMDR"
    // (Info and Practice detections skipped; Fixed detection not opened).
    let (status, vulns_clean) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns_clean}");
    let clean_items = vulns_clean["vulnerabilities"].as_array().unwrap();
    assert_eq!(clean_items.len(), 1, "{vulns_clean}");
    assert_eq!(clean_items[0]["scannerName"], "Qualys VMDR");
    assert_eq!(clean_items[0]["status"], "open");
    assert_eq!(
        clean_items[0]["externalKey"],
        format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_LOW_CLEAN}")
    );

    let scanned_check_id = clean["latestRun"]["scannedCheckId"]
        .as_str()
        .unwrap()
        .to_owned();
    let sla_check_id = clean["latestRun"]["slaCheckId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Replay both exported portable bundles and prove tampering fails.
    for check_id in [&scanned_check_id, &sla_check_id] {
        let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
        assert!(bytes.len() <= portable::MAX_BYTES);
        let bundle_text = String::from_utf8_lossy(&bytes);
        assert_no_secret_leak(
            "portable bundle",
            &bundle_text,
            &user_path_str,
            &pass_path_str,
        );

        let verified =
            portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
                .unwrap();
        assert_eq!(verified.outcome.as_str(), "passed");

        let bundle: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
        let replayed = bundle
            .replay_judged(replayable_rules(), &replay_judges())
            .unwrap();
        assert_eq!(replayed.outcome.as_str(), "passed");

        let mut tampered_outcome: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
        tampered_outcome.record["outcome"] = json!("failed");
        assert!(
            tampered_outcome
                .replay_judged(replayable_rules(), &replay_judges())
                .is_err(),
            "tampered outcome must fail offline replay"
        );

        let mut tampered_judged: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
        if let Some(obj) = tampered_judged.record["judged"].as_object_mut() {
            if obj.contains_key("inScope") {
                obj.insert("inScope".to_owned(), json!(999));
            } else {
                obj.insert("openCritical".to_owned(), json!(999));
            }
        }
        assert!(
            tampered_judged
                .replay_judged(replayable_rules(), &replay_judges())
                .is_err(),
            "tampered judged summary must fail offline replay"
        );

        let stored_record: Value = sqlx::query_scalar(
            "SELECT record FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(check_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_no_secret_leak(
            "connector_check_records.record",
            &stored_record.to_string(),
            &user_path_str,
            &pass_path_str,
        );
    }

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM qualys_vmdr_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_no_secret_leak(
        "qualys_vmdr_runs.receipt",
        &stored_receipt.to_string(),
        &user_path_str,
        &pass_path_str,
    );
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    assert_eq!(receipt.replay(), Some((Outcome::Passed, Outcome::Passed)));

    // 2. CODE 1980 multi-page XML pagination -> collects both pages of hosts & detections and
    //    passes both rules.
    fake.paginated_1980();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 2).await;

    let (status, paged) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{paged}");
    assert_eq!(paged["latestRun"]["outcome"], "passed");
    assert_eq!(paged["latestRun"]["complete"], true);
    assert_eq!(paged["latestRun"]["scanned"]["inScopeHosts"], 2);
    assert!(
        paged["latestRun"]["scanned"]["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|host| host["id"] == HOST_PAGE2_ID),
        "expected page-2 host from CODE 1980 pagination: {paged}"
    );

    // 3. Qualys `Auditor` role refusal (XML `<CODE>1901</CODE>`) -> `insufficient_evidence`,
    //    `complete: false`, `permissions[0].granted == false`, and existing open register rows
    //    are NOT auto-closed (`scan_complete = false`).
    fake.auditor_role_xml_1901();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 3).await;

    let (status, auditor_refused) =
        get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{auditor_refused}");
    assert_eq!(auditor_refused["latestRun"]["complete"], false);
    assert_eq!(
        auditor_refused["latestRun"]["scanned"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        auditor_refused["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(auditor_refused["permissions"][0]["granted"], false);
    assert_eq!(auditor_refused["health"], "degraded");

    let (status, vulns_after_1901) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns_after_1901}");
    assert!(
        vulns_after_1901["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["status"] == "open"),
        "Auditor 1901 refusal must never auto-close existing register rows: {vulns_after_1901}"
    );

    // 4. XXE `<!DOCTYPE` / `<!ENTITY` payload -> fail-closed `insufficient_evidence`,
    //    `complete: false`, and still preserves open register rows.
    fake.xxe_doctype_payload();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 4).await;

    let (status, xxe_view) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{xxe_view}");
    assert_eq!(xxe_view["latestRun"]["complete"], false);
    assert_eq!(
        xxe_view["latestRun"]["scanned"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        xxe_view["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );

    let (status, vulns_after_xxe) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns_after_xxe}");
    assert!(
        vulns_after_xxe["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["status"] == "open"),
        "XXE rejection must never auto-close existing register rows: {vulns_after_xxe}"
    );

    // 5. Scan too old (30d) -> `hosts-scanned` fails, `sla` is `insufficient_evidence`.
    fake.scan_too_old();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 5).await;

    let (status, stale) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{stale}");
    assert_eq!(stale["latestRun"]["complete"], true);
    assert_eq!(stale["latestRun"]["scanned"]["outcome"], "failed");
    assert_eq!(stale["latestRun"]["scanned"]["staleScan"], 1);
    assert_eq!(
        stale["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );

    // 6. Never-scanned host -> `hosts-scanned` fails (`neverScanned == 1`).
    fake.never_scanned();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 6).await;

    let (status, never) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{never}");
    assert_eq!(never["latestRun"]["scanned"]["outcome"], "failed");
    assert_eq!(never["latestRun"]["scanned"]["neverScanned"], 1);
    assert_eq!(
        never["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );

    // 7. HTTP 401 -> `credentials_refused`, `health == "revoked"`, zero credential leakage.
    fake.auth_refused_401();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 7).await;

    let (status, revoked) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["health"], "revoked");
    assert_eq!(revoked["latestRun"]["complete"], false);
    assert_eq!(revoked["latestRun"]["failure"], "credentials_refused");
    assert_no_secret_leak(
        "revoked GET response",
        &revoked.to_string(),
        &user_path_str,
        &pass_path_str,
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn qualys_vmdr_sla_settings_upstream_ignored_and_open_compliance_dispositions() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeQualysVmdr::start().await;
    fake.upstream_ignored_and_disabled();
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        &workspace,
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let priya = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let elena = sign_in(&pool, &deployment, &workspace, "elena", Role::Operator).await;
    configure_qualys_settings(&deployment, &priya).await;

    let priya_run = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Upstream `IS_IGNORED=1` (60d critical) and `IS_DISABLED=1` (50d high) without Open
    //    Compliance approval MUST still fail SLA while recording upstream flags.
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &priya,
        priya_run.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 1).await;

    let (status, view1) = get(&deployment, "/api/connectors/qualys-vmdr", &priya).await;
    assert_eq!(status, StatusCode::OK, "{view1}");
    assert_eq!(view1["latestRun"]["scanned"]["outcome"], "passed");
    assert_eq!(view1["latestRun"]["sla"]["outcome"], "failed");
    assert_eq!(view1["latestRun"]["sla"]["overdueCritical"], 1);
    assert_eq!(view1["latestRun"]["sla"]["overdueHigh"], 1);
    assert_eq!(view1["latestRun"]["sla"]["ignoredUpstreamCount"], 1);
    assert_eq!(view1["latestRun"]["sla"]["disabledUpstreamCount"], 1);

    // 2. Updating critical_days and high_days via PUT /api/test-catalog/{ruleId}/settings/{key}
    //    changes next run's SLA outcome to passed.
    for (key, days) in [(CRITICAL_DAYS.key, 90), (HIGH_DAYS.key, 90)] {
        let (status, updated) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", SLA_RULE.id),
            &priya,
            json!({ "state": "operator", "value": { "kind": "days", "days": days } }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{key}: {updated}");
    }
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &priya,
        priya_run.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 2).await;

    let (status, relaxed) = get(&deployment, "/api/connectors/qualys-vmdr", &priya).await;
    assert_eq!(status, StatusCode::OK, "{relaxed}");
    assert_eq!(relaxed["latestRun"]["sla"]["outcome"], "passed");
    assert_eq!(relaxed["latestRun"]["sla"]["overdueCritical"], 0);
    assert_eq!(relaxed["latestRun"]["sla"]["overdueHigh"], 0);

    // 3. Tighten deadlines back to 14d/30d and approve Open Compliance dispositions (`accepted`
    //    on the critical finding, `false_positive` on the high finding).
    configure_qualys_settings(&deployment, &priya).await;

    let (status, vulns) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns}");
    let items = vulns["vulnerabilities"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{vulns}");

    let crit_key = format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_CRIT_IGNORED}");
    let high_key = format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_HIGH_DISABLED}");
    let crit_id = items
        .iter()
        .find(|item| item["externalKey"] == crit_key)
        .expect("overdue critical finding")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let high_id = items
        .iter()
        .find(|item| item["externalKey"] == high_key)
        .expect("overdue high finding")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let today_utc: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let future_expiry = today_utc.checked_add_days(Days::new(30)).unwrap();

    // Dual-control `accepted` on the upstream-ignored critical finding.
    let (status, proposed) = post(
        &deployment,
        &format!("/api/vulnerabilities/{crit_id}/acceptances"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "qualys-acc-prop-1",
            "reason": "Compensating network segmentation verified for legacy TLS listener.",
            "expiresOn": future_expiry.format("%Y-%m-%d").to_string(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let acceptance_id = proposed["vulnerability"]["acceptance"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, approved) = post(
        &deployment,
        &format!("/api/vulnerabilities/{crit_id}/acceptances/{acceptance_id}/decision"),
        &elena,
        json!({
            "workspaceId": workspace,
            "memberId": "elena",
            "requestId": "qualys-acc-approve-1",
            "decision": "approved",
            "reason": "Independent approval of compensating segmentation.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["vulnerability"]["status"], "accepted");

    // Dual-control `false_positive` on the high finding.
    let (status, fp_proposed) = post(
        &deployment,
        &format!("/api/vulnerabilities/{high_id}/false-positive"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "qualys-fp-prop-1",
            "reason": "Backported vendor security patch verified via package manifest.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fp_proposed}");
    let fp_id = fp_proposed["vulnerability"]["falsePositiveProposal"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, fp_confirmed) = post(
        &deployment,
        &format!("/api/vulnerabilities/{high_id}/false-positive/{fp_id}/decision"),
        &elena,
        json!({
            "workspaceId": workspace,
            "memberId": "elena",
            "requestId": "qualys-fp-confirm-1",
            "decision": "confirmed",
            "reason": "Confirmed vendor backport resolves QID 380401.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fp_confirmed}");
    assert_eq!(fp_confirmed["vulnerability"]["status"], "false_positive");

    // Re-run under tight 14d/30d deadlines -> SLA now passes with disposedCount == 2 and zero
    // duplicate register rows.
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &priya,
        priya_run,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 3).await;

    let (status, after_disp) = get(&deployment, "/api/connectors/qualys-vmdr", &priya).await;
    assert_eq!(status, StatusCode::OK, "{after_disp}");
    assert_eq!(after_disp["latestRun"]["sla"]["outcome"], "passed");
    assert_eq!(after_disp["latestRun"]["sla"]["overdueCritical"], 0);
    assert_eq!(after_disp["latestRun"]["sla"]["overdueHigh"], 0);
    assert_eq!(after_disp["latestRun"]["sla"]["disposedCount"], 2);

    let (status, vulns_after) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns_after}");
    assert_eq!(
        vulns_after["vulnerabilities"].as_array().unwrap().len(),
        2,
        "dispositions must not create duplicate register rows: {vulns_after}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn qualys_vmdr_schedule_conflict_inventory_disconnect_reconnect_and_shared_views() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeQualysVmdr::start().await;
    fake.scanned_and_clean();
    let (_dir, user_path, pass_path) = credential_files();
    let user_path_str = user_path.to_str().unwrap().to_owned();
    let pass_path_str = pass_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        QualysPlatform::Eu1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let scope_id = config.scope_id();
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    configure_qualys_settings(&deployment, &operator).await;

    // 1. Schedule validation: 0 and 169 rejected with 400; 24 saved with 200.
    for bad_hours in [0, 169] {
        let (status, bad) = post(
            &deployment,
            "/api/connectors/qualys-vmdr/schedule",
            &operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": bad_hours,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_hours}: {bad}");
        assert_eq!(bad["error"], "invalid_schedule_interval");
    }

    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(scheduled["schedule"]["enabled"], true);
    assert_eq!(scheduled["schedule"]["intervalHours"], 24);
    assert!(scheduled["nextRunAt"].is_string());

    // 2. Active lease returns 409 qualys_vmdr_run_in_progress.
    sqlx::query(
        "UPDATE qualys_vmdr_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, conflict) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "qualys_vmdr_run_in_progress");

    // Release lease and run cleanly.
    sqlx::query(
        "UPDATE qualys_vmdr_check_schedules SET lease_until = NULL WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 1).await;

    // 3. Shared views: connector_inventory, test_catalog, connector_coverage, workspace_activity.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    assert_no_secret_leak(
        "inventory",
        &inventory.to_string(),
        &user_path_str,
        &pass_path_str,
    );
    let qualys_inv = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "qualys_vmdr")
        .expect("qualys_vmdr missing from connector inventory");
    assert_eq!(qualys_inv["collection"], "connected");
    assert_eq!(qualys_inv["health"], "healthy");
    assert_eq!(qualys_inv["resources"], json!([scope_id]));
    assert_eq!(qualys_inv["secretReference"]["source"], "setting");
    assert_eq!(
        qualys_inv["secretReference"]["reference"],
        "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE"
    );

    let (status, catalog) = get(&deployment, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    for rule_id in [SCANNED_RULE.id, SLA_RULE.id] {
        let entry = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from /api/test-catalog"));
        assert_eq!(entry["provider"], "qualys_vmdr");
        assert_eq!(entry["connectorHealth"], "verified");
        assert_eq!(entry["state"], "run");
        assert_eq!(
            entry["cadence"],
            json!({ "kind": "scheduled", "intervalHours": 24 })
        );
    }

    let (status, coverage) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let qualys_cov = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "qualys_vmdr")
        .expect("qualys_vmdr missing from /api/connector-coverage");
    assert_eq!(qualys_cov["state"], "healthy");
    for rule_id in [SCANNED_RULE.id, SLA_RULE.id] {
        let test = qualys_cov["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from qualys_vmdr coverage"));
        assert_eq!(test["covers"], true, "{rule_id}: {test}");
        assert_eq!(test["partialReasons"], json!([]), "{rule_id}");
        assert_eq!(test["unreadScopes"], json!([]), "{rule_id}");
    }

    let (status, by_kind) = get(
        &deployment,
        "/api/workspace/activity?kind=qualys_vmdr_collected,qualys_vmdr_schedule_configured",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_kind}");
    let kind_events: Vec<&str> = by_kind["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ev| ev["kind"].as_str().unwrap())
        .collect();
    assert!(kind_events.contains(&"qualys_vmdr_collected"), "{by_kind}");
    assert!(
        kind_events.contains(&"qualys_vmdr_schedule_configured"),
        "{by_kind}"
    );
    assert_eq!(
        workspace_activity::event_label("qualys_vmdr_collected"),
        "Qualys VMDR check run"
    );
    assert_eq!(
        workspace_activity::event_label("qualys_vmdr_schedule_configured"),
        "Qualys VMDR schedule updated"
    );

    // 4. Scheduled run via claim_due + run resolves operator actor and records run #2.
    sqlx::query(
        "UPDATE qualys_vmdr_check_schedules
         SET next_due_at = statement_timestamp() - interval '10 minutes', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let claim = claim_due(&pool, &workspace)
        .await
        .unwrap()
        .expect("due scheduled Qualys VMDR claim");
    let scheduled_summary = run(&pool, &config, &claim, deadline(), Trigger::Scheduled, None)
        .await
        .expect("scheduled Qualys VMDR run must commit");
    assert!(scheduled_summary.complete);
    assert_eq!(scheduled_summary.scanned_outcome, Outcome::Passed);
    assert_eq!(scheduled_summary.sla_outcome, Outcome::Passed);

    // 5. Incomplete run (HTTP 403 Auditor refusal) -> My Work connector attention + ops_metrics.
    fake.auditor_role_http_403();
    let (status, _) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_qualys_runs(&pool, &workspace, 3).await;

    let (status, my_work) = get(&deployment, "/api/my-work", &operator).await;
    assert_eq!(status, StatusCode::OK, "{my_work}");
    let attention = my_work["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "connector_attention" && item["id"] == "qualys_vmdr");
    assert!(
        attention.is_some_and(|item| item["title"] == "Qualys VMDR"),
        "degraded Qualys VMDR connection must appear in My Work: {my_work}"
    );

    sqlx::query(
        "UPDATE qualys_vmdr_check_schedules
         SET next_due_at = statement_timestamp() - interval '10 minutes', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let metrics_state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ROUTER_ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let snapshot = open_compliance_views::ops_metrics::collect(&metrics_state)
        .await
        .unwrap();
    let qualys_metrics = snapshot
        .connectors
        .iter()
        .find(|item| item.provider == Provider::QualysVmdr)
        .expect("Provider::QualysVmdr missing from ops_metrics");
    assert!(qualys_metrics.last_complete_collection_timestamp_seconds > 0.0);
    assert!(qualys_metrics.failed_runs_total >= 1);
    assert!(qualys_metrics.due_schedules >= 1);
    assert!(qualys_metrics.scheduler_lag_seconds >= 300.0);
    let rendered = open_compliance_views::ops_metrics::render(&snapshot);
    assert!(rendered.contains("open_compliance_scheduler_lag_seconds{connector=\"qualys_vmdr\"}"));
    assert!(
        rendered.contains("open_compliance_connector_failed_runs_total{connector=\"qualys_vmdr\"}")
    );

    // 6. Disconnect blocks runs & enabling schedule with 409; reconnect restores.
    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/qualys_vmdr/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, disconnected) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["disconnected"], true);
    assert_eq!(disconnected["nextRunAt"], Value::Null);

    let (status, blocked_run) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked_run}");
    assert_eq!(blocked_run["error"], "connector_disconnected");

    let (status, blocked_sched) = post(
        &deployment,
        "/api/connectors/qualys-vmdr/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked_sched}");
    assert_eq!(blocked_sched["error"], "connector_disconnected");

    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/qualys_vmdr/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, reconnected) = get(&deployment, "/api/connectors/qualys-vmdr", &operator).await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["disconnected"], false);
    assert!(reconnected["nextRunAt"].is_string());
}
