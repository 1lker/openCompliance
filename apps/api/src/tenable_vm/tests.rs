//! Tenable Vulnerability Management router and database integration tests against a disposable
//! PostgreSQL database and synthetic local Tenable VM REST API server. No test calls a live
//! Tenable VM tenant.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, Deployment,
    rules::{
        CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_ASSETS, Outcome, Receipt, SCAN_WINDOW_DAYS,
        SCANNED_RULE, SLA_RULE,
    },
    test_support::{
        ACCESS_KEY, ASSET_API_UUID, ASSET_CONTAINER_UUID, ASSET_WEB_UUID, FakeTenableVm,
        PLUGIN_TLS_LOW, RAW_PLUGIN_OUTPUT_SENTINEL, SECRET_KEY, UNKNOWN_SECRET_SENTINEL, key_files,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::portable,
    control_register::starter_controls::library,
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post, sign_in},
    },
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

async fn recorded_tenable_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM tenable_vm_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM tenable_vm_check_schedules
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
    panic!("the Tenable VM run did not record");
}

async fn configure_tenable_settings(deployment: &Router, cookie: &str) {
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

fn assert_no_secret_leak(label: &str, text: &str, access_path: &str, secret_path: &str) {
    for (name, sentinel) in [
        ("Tenable access key", ACCESS_KEY),
        ("Tenable secret key", SECRET_KEY),
        ("unknown JSON sentinel", UNKNOWN_SECRET_SENTINEL),
        ("raw plugin output sentinel", RAW_PLUGIN_OUTPUT_SENTINEL),
        ("access key file path", access_path),
        ("secret key file path", secret_path),
    ] {
        assert!(!text.contains(sentinel), "{label} leaked {name}: {text}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tenable_vm_role_boundaries_and_cross_workspace_isolation() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let fake = FakeTenableVm::start().await;
    let (_dir, access_path, secret_path) = key_files();
    let access_path_str = access_path.to_str().unwrap().to_owned();
    let secret_path_str = secret_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        Deployment::Cloud,
        fake.origin.clone(),
        access_path,
        secret_path,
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

    // 1. Unauthenticated requests get 401 on all three Tenable VM routes.
    for (method, path, body) in [
        (Method::GET, "/api/connectors/tenable-vm", None),
        (
            Method::POST,
            "/api/connectors/tenable-vm/runs",
            Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
        ),
        (
            Method::POST,
            "/api/connectors/tenable-vm/schedule",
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

    // 2. Non-operator roles get 403 role_not_allowed on all three Tenable VM routes.
    for (role_name, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, read_body) = get(&deployment, "/api/connectors/tenable-vm", cookie).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} GET: {read_body}"
        );
        assert_eq!(read_body["error"], "role_not_allowed");

        let (status, run_body) = post(
            &deployment,
            "/api/connectors/tenable-vm/runs",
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
            "/api/connectors/tenable-vm/schedule",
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
        "/api/connectors/tenable-vm/runs",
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
        "/api/connectors/tenable-vm",
        Some(&other_operator),
        None,
    )
    .await;
    let (status_b, read_bytes_b) = request_raw(
        &unconfigured,
        Method::GET,
        "/api/connectors/tenable-vm",
        Some(&other_operator),
        None,
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(read_bytes_a, read_bytes_b);
    let other_read: Value = serde_json::from_slice(&read_bytes_a).unwrap();
    assert_eq!(other_read["configured"], false);
    assert_eq!(other_read["deployment"], Value::Null);
    assert_eq!(other_read["scopeId"], Value::Null);
    assert_eq!(other_read["credentialSource"], Value::Null);
    assert_eq!(other_read["latestRun"], Value::Null);
    let other_text = String::from_utf8_lossy(&read_bytes_a);
    assert!(!other_text.contains(&workspace));
    assert_no_secret_leak(
        "cross-workspace GET",
        &other_text,
        &access_path_str,
        &secret_path_str,
    );

    // 5. Cross-workspace POST /runs, POST /schedule, and inventory disconnect answer 404
    //    byte-identically to unconfigured.
    for (path, payload) in [
        (
            "/api/connectors/tenable-vm/runs",
            json!({ "workspaceId": other_workspace, "memberId": "sam" }),
        ),
        (
            "/api/connectors/tenable-vm/schedule",
            json!({
                "workspaceId": other_workspace,
                "memberId": "sam",
                "intervalHours": 24,
                "enabled": true,
            }),
        ),
        ("/api/connectors/inventory/tenable_vm/disconnect", json!({})),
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
async fn tenable_vm_end_to_end_fixtures_offline_replay_tamper_and_zero_secret_leakage() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeTenableVm::start().await;
    fake.scanned_and_clean();

    let (_dir, access_path, secret_path) = key_files();
    let access_path_str = access_path.to_str().unwrap().to_owned();
    let secret_path_str = secret_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        Deployment::Cloud,
        fake.origin.clone(),
        access_path,
        secret_path,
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
            IN_SCOPE_ASSETS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["bad\nasset"] } }),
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

    configure_tenable_settings(&deployment, &operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Scanned & clean -> both rules pass, vulnerabilities synced, closure date recorded,
    //    offline Receipt::replay() and portable Bundle::replay_judged match, tamper fails.
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/tenable-vm/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(accepted["running"], true);
    recorded_tenable_runs(&pool, &workspace, 1).await;

    let (status, clean) = get(&deployment, "/api/connectors/tenable-vm", &operator).await;
    assert_eq!(status, StatusCode::OK, "{clean}");
    assert_eq!(clean["configured"], true);
    assert_eq!(clean["deployment"], "cloud");
    assert_eq!(clean["scopeId"], "cloud");
    assert_eq!(
        clean["credentialSource"],
        "Tenable Vulnerability Management API keys"
    );
    assert_eq!(clean["health"], "verified");
    assert_eq!(clean["latestRun"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["complete"], true);
    assert_eq!(clean["latestRun"]["scanned"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["scanned"]["inScopeAssets"], 2);
    assert_eq!(clean["latestRun"]["scanned"]["recentlyScanned"], 2);
    assert_eq!(clean["latestRun"]["sla"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["sla"]["fixedCount"], 1);
    assert_eq!(clean["permissions"][0]["granted"], true);
    assert_eq!(clean["permissions"][1]["granted"], true);
    let web_asset = clean["latestRun"]["scanned"]["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|asset| asset["id"] == ASSET_WEB_UUID)
        .expect("prod-web-01 asset");
    assert_eq!(web_asset["scanStatus"], "recent");
    assert_eq!(web_asset["fixedCount"], 1);
    assert!(web_asset["latestClosureAt"].is_string(), "{web_asset}");
    assert!(
        clean["latestRun"]["scanned"]["assets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|asset| asset["id"] == ASSET_API_UUID),
        "expected prod-api-01 asset"
    );
    assert_no_secret_leak(
        "clean GET response",
        &clean.to_string(),
        &access_path_str,
        &secret_path_str,
    );

    // Vulnerabilities register received the open finding under scanner_name = "Tenable VM"
    // (info findings are skipped and fixed findings are not created as open).
    let (status, vulns_clean) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns_clean}");
    let clean_items = vulns_clean["vulnerabilities"].as_array().unwrap();
    assert_eq!(clean_items.len(), 1, "{vulns_clean}");
    assert_eq!(clean_items[0]["scannerName"], "Tenable VM");
    assert_eq!(clean_items[0]["status"], "open");
    assert_eq!(
        clean_items[0]["externalKey"],
        format!("tenable_vm:cloud:{ASSET_WEB_UUID}:{PLUGIN_TLS_LOW}:443/tcp")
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
            &access_path_str,
            &secret_path_str,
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
            &access_path_str,
            &secret_path_str,
        );
    }

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM tenable_vm_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_no_secret_leak(
        "tenable_vm_runs.receipt",
        &stored_receipt.to_string(),
        &access_path_str,
        &secret_path_str,
    );
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    assert_eq!(receipt.replay(), Some((Outcome::Passed, Outcome::Passed)));

    // 2. Unreadable export (`status: "ERROR"` / `"CANCELLED"`): both rules return
    //    `insufficient_evidence`, `complete: false`, and existing open register rows are NOT
    //    auto-closed (`scan_complete = false`).
    fake.unreadable_export_error();
    let (status, _) = post(
        &deployment,
        "/api/connectors/tenable-vm/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_tenable_runs(&pool, &workspace, 2).await;

    let (status, errored) = get(&deployment, "/api/connectors/tenable-vm", &operator).await;
    assert_eq!(status, StatusCode::OK, "{errored}");
    assert_eq!(errored["latestRun"]["complete"], false);
    assert_eq!(
        errored["latestRun"]["scanned"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        errored["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(errored["health"], "degraded");

    let (status, vulns_after_err) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vulns_after_err}");
    assert_eq!(
        vulns_after_err["vulnerabilities"][0]["status"], "open",
        "unreadable export must never auto-close existing register rows: {vulns_after_err}"
    );

    // 3. Multi-chunk export (`QUEUED -> PROCESSING -> FINISHED` with chunks [2, 1]) collects both
    //    host and container assets and passes both rules.
    fake.multi_chunk_export();
    let (status, _) = post(
        &deployment,
        "/api/connectors/tenable-vm/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_tenable_runs(&pool, &workspace, 3).await;

    let (status, chunked) = get(&deployment, "/api/connectors/tenable-vm", &operator).await;
    assert_eq!(status, StatusCode::OK, "{chunked}");
    assert_eq!(chunked["latestRun"]["outcome"], "passed");
    assert_eq!(chunked["latestRun"]["scanned"]["inScopeAssets"], 2);
    assert!(
        chunked["latestRun"]["scanned"]["assets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|asset| asset["id"] == ASSET_CONTAINER_UUID),
        "expected container asset from chunk 2: {chunked}"
    );

    // 4. Scan too old (25d) & never-scanned asset -> `assets-scanned` fails, `sla` is
    //    `insufficient_evidence` because stale/unscanned assets prevent proving clean SLA.
    fake.scan_too_old_and_never_scanned();
    let (status, _) = post(
        &deployment,
        "/api/connectors/tenable-vm/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_tenable_runs(&pool, &workspace, 4).await;

    let (status, stale) = get(&deployment, "/api/connectors/tenable-vm", &operator).await;
    assert_eq!(status, StatusCode::OK, "{stale}");
    assert_eq!(stale["latestRun"]["complete"], true);
    assert_eq!(stale["latestRun"]["scanned"]["outcome"], "failed");
    assert_eq!(stale["latestRun"]["scanned"]["staleAssets"], 1);
    assert_eq!(stale["latestRun"]["scanned"]["neverScanned"], 1);
    assert_eq!(
        stale["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );

    // 5. 403 missing Can View on All Assets with overdue vuln -> `scanned` is
    //    `insufficient_evidence` (missing_permission), `sla` fails on the proven breach,
    //    `complete: false`, and permission granted flag reflects false.
    fake.permission_denied_assets_with_overdue_vuln();
    let (status, _) = post(
        &deployment,
        "/api/connectors/tenable-vm/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_tenable_runs(&pool, &workspace, 5).await;

    let (status, perm_denied) = get(&deployment, "/api/connectors/tenable-vm", &operator).await;
    assert_eq!(status, StatusCode::OK, "{perm_denied}");
    assert_eq!(perm_denied["latestRun"]["complete"], false);
    assert_eq!(
        perm_denied["latestRun"]["scanned"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(perm_denied["latestRun"]["sla"]["outcome"], "failed");
    assert_eq!(perm_denied["permissions"][0]["granted"], false);

    // 6. 401 invalid credentials -> `credentials_refused`, `health == "revoked"`, both rules
    //    `insufficient_evidence`, and zero secret leakage.
    fake.set_expected_keys("rotated-other-access", "rotated-other-secret");
    let (status, _) = post(
        &deployment,
        "/api/connectors/tenable-vm/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_tenable_runs(&pool, &workspace, 6).await;

    let (status, revoked) = get(&deployment, "/api/connectors/tenable-vm", &operator).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["health"], "revoked");
    assert_eq!(revoked["latestRun"]["complete"], false);
    assert_eq!(revoked["latestRun"]["failure"], "credentials_refused");
    assert_eq!(
        revoked["latestRun"]["scanned"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        revoked["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );
    assert_no_secret_leak(
        "revoked GET response",
        &revoked.to_string(),
        &access_path_str,
        &secret_path_str,
    );
}
