//! Datadog router and database integration tests against a disposable PostgreSQL database and
//! synthetic local Datadog API server. No test calls live Datadog APIs.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, RunError, claim_due, deadline,
    rules::{MIN_LOG_RETENTION_DAYS, Outcome, RULE, Receipt},
    run_scheduled, schedule,
    test_support::{
        API_KEY, APP_KEY, ARCHIVES_PATH, FakeDatadog, INDEXES_PATH, MONITORS_FIRST_PAGE, Page,
        SECURITY_RULES_FIRST_PAGE, key_files, monitor, security_rule, security_rules_page,
        settings_with,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{Provider, portable},
    control_register::starter_controls::library,
    installation_identity,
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

async fn recorded_datadog_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM datadog_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM datadog_check_schedules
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
    panic!("the Datadog run did not record");
}

async fn activate_iso_27001(deployment: &Router, cookie: &str, workspace: &str, member: &str) {
    let (status, body) = post(
        deployment,
        "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
        cookie,
        json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": "activate-iso-27001",
            "active": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn datadog_coverage_test(deployment: &Router, cookie: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "datadog")
        .expect("datadog missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == RULE.id)
        .expect(
            "datadog-log-retention-archives-and-detection-rules missing from connector coverage",
        )
        .clone()
}

fn assert_no_secrets_leaked(haystacks: &[String], secrets: &[&str]) {
    for secret in secrets {
        for text in haystacks {
            assert!(
                !text.contains(secret),
                "unexpected secret leaked in stored or returned output"
            );
        }
    }
}

#[test]
fn setup_doc_documents_datadog_env_vars_sites_permissions_and_settings() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## Datadog setup")
        .expect("Datadog setup section missing");
    let section = &doc[start..];

    for expected in [
        "Datadog Read Only Role",
        "OPEN_COMPLIANCE_DATADOG_WORKSPACE",
        "OPEN_COMPLIANCE_DATADOG_SITE",
        "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
        "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
        "datadoghq.com",
        "us3.datadoghq.com",
        "us5.datadoghq.com",
        "datadoghq.eu",
        "ap1.datadoghq.com",
        "ap2.datadoghq.com",
        "uk1.datadoghq.com",
        "ddog-gov.com",
        "us2.ddog-gov.com",
        "logs_read_config",
        "logs_read_archives",
        "security_monitoring_rules_read",
        "monitors_read",
        "logs_read_data",
        "logs_read_index_data",
        "scope the Application Key",
        "event alert",
        "min_log_retention_days",
        "Required log retention period",
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md Datadog section missing {expected:?}"
        );
    }
    assert!(
        !section.contains("SIEM alert"),
        "docs/connector-setup.md Datadog section must not cite undocumented SIEM alert monitors"
    );
    assert!(
        section.contains("Datadog Read Only Role")
            && section.contains("never use it with an unscoped Application Key"),
        "docs/connector-setup.md must warn that Datadog Read Only Role grants raw log read access unless the Application Key is scoped"
    );
}

/// Datadog passes when every index meets required retention (including Flex Logs total retention),
/// at least one working archive exists, and at least one detection rule is active; the exported
/// check and DB receipt replay offline, Connector coverage marks it covered, the check pins to the
/// adopted starter control, and zero secrets leak.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_datadog_passes_replays_covers_and_pins_to_logging_control() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let (status, before_adopt) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_adopt}");
    let starter_ids: Vec<&str> = before_adopt["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["entryId"].as_str())
        .collect();
    assert!(
        starter_ids.contains(&"logging-and-monitoring"),
        "{starter_ids:?}"
    );
    assert!(
        starter_ids.contains(&"records-protection"),
        "{starter_ids:?}"
    );

    let shipped = library::shipped().unwrap_or_else(|_| panic!("shipped starter library"));
    let (status, adopted) = post(
        &deployment,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "adopt-logging-and-monitoring",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "iso-iec-27001", "edition": "2022"}],
            "entryIds": ["logging-and-monitoring"],
            "ownerMemberId": "priya",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .expect("logging-and-monitoring adoption should create a control")
        .to_owned();

    // Configure Required log retention period = 90 days.
    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, MIN_LOG_RETENTION_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, running) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{running}");
    assert_eq!(running["running"], true);
    recorded_datadog_runs(&pool, &workspace, 1).await;

    let (status, connection) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["site"], "datadoghq.com");
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["parameters"]["minLogRetentionDays"], 90);
    for idx in 0..4 {
        assert_eq!(connection["permissions"][idx]["granted"], true);
    }
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(
        connection["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "readable",
        })
    );
    assert_eq!(connection["latestRun"]["assessment"]["indexesTotal"], 2);
    assert_eq!(
        connection["latestRun"]["assessment"]["indexesMeetingRetention"],
        2
    );
    assert_eq!(connection["latestRun"]["assessment"]["workingArchives"], 1);
    assert_eq!(
        connection["latestRun"]["assessment"]["enabledDetectionRulesTotal"],
        2
    );
    let check_id = connection["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Offline replay via portable::verify_judged and stored DB receipt.
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    let stored_receipt: Value =
        sqlx::query_scalar("SELECT receipt FROM datadog_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));
    assert_eq!(
        receipt.replay(&settings_with(Some(90))).outcome,
        Outcome::Passed
    );
    assert_eq!(
        receipt.replay(&settings_with(Some(400))).outcome,
        Outcome::Failed
    );

    let stored_record: Value = sqlx::query_scalar(
        "SELECT record FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&check_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Connector coverage counts this decided run as covered.
    let covered = datadog_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");

    // Pin the check to the adopted logging-and-monitoring control.
    let (status, review) = get(
        &deployment,
        &format!("/api/checks/{check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let evidence_digest = review["evidenceRevisionDigest"].as_str().unwrap();
    let (status, link) = post(
        &deployment,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "expectedRevision": 1,
            "checkId": check_id,
            "evidenceRevisionDigest": evidence_digest,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link}");
    assert_eq!(link["link"]["result"], "passed");

    let (_, after_pin) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(after_pin["controls"][0]["controlId"], control_id.as_str());
    assert_eq!(after_pin["controls"][0]["checkId"], check_id.as_str());

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'datadog_collected'",
            &workspace,
        )
        .await,
        1
    );

    // Workspace activity connector filter includes `datadog_collected`.
    let (status, activity) = get(
        &deployment,
        "/api/workspace/activity?recordType=connector&kind=datadog_collected",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{activity}");
    assert_eq!(events[0]["kind"], "datadog_collected");

    // Operational metrics snapshot includes Provider::Datadog and renders Prometheus series.
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ROUTER_ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let snapshot = open_compliance_views::ops_metrics::collect(&state)
        .await
        .unwrap();
    let datadog_metric = snapshot
        .connectors
        .iter()
        .find(|item| item.provider == Provider::Datadog)
        .expect("datadog missing from ops_metrics snapshot");
    assert!(datadog_metric.last_complete_collection_timestamp_seconds > 0.0);
    let rendered = open_compliance_views::ops_metrics::render(&snapshot);
    assert!(rendered.contains("open_compliance_scheduler_lag_seconds{connector=\"datadog\"}"));
    assert!(rendered.contains(
        "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"datadog\"}"
    ));
    assert!(
        rendered.contains("open_compliance_connector_failed_runs_total{connector=\"datadog\"}")
    );

    let exported_text = String::from_utf8(bytes).unwrap();
    assert_no_secrets_leaked(
        &[
            connection.to_string(),
            exported_text,
            stored_receipt.to_string(),
            stored_record.to_string(),
        ],
        &[API_KEY, APP_KEY, "SYNTHETIC_DROP_ME_ACCESS_KEY"],
    );
}

/// Unset retention setting, short retention, missing archive, zero detection rules, missing
/// permission, and unlicensed Cloud SIEM each record their expected verdict and replay offline.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn datadog_outcomes_unset_short_retention_no_archive_zero_rules_and_unreadable_replay() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let settings_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, MIN_LOG_RETENTION_DAYS.key
    );

    // Run 1: unset min_log_retention_days -> insufficient_evidence (setting_not_set), verified health, not covered.
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 1).await;

    let (_, unset) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(unset["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(unset["health"], "verified");
    assert_eq!(
        unset["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "readable",
        })
    );
    assert_eq!(
        unset["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        unset["latestRun"]["assessment"]["missingParameters"],
        json!(["minLogRetentionDays"])
    );
    let unset_check = unset["latestRun"]["checkId"].as_str().unwrap();
    let (status, check_detail) = get(
        &deployment,
        &format!("/api/checks/{unset_check}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert_eq!(
        check_detail["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        check_detail["check"]["source"]["unsetSettings"],
        json!([MIN_LOG_RETENTION_DAYS.label])
    );
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, unset_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    let unset_cov = datadog_coverage_test(&deployment, &operator).await;
    assert_eq!(unset_cov["covers"], false, "{unset_cov}");
    assert_eq!(
        unset_cov["partialReasons"],
        json!(["setting_not_set"]),
        "{unset_cov}"
    );
    assert_eq!(unset_cov["lastCompleteRunAt"], Value::Null, "{unset_cov}");
    assert_eq!(
        unset_cov["unreadScopes"],
        json!([{
            "targetId": "datadoghq.com",
            "targetName": "Datadog US1 (datadoghq.com)",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["setting_not_set"],
            "unsetSettings": [MIN_LOG_RETENTION_DAYS.label],
            "runReason": null,
        }]),
        "{unset_cov}"
    );

    // Configure Required log retention period = 90 days.
    let (status, _) = put(
        &deployment,
        &settings_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run 2: retention short (15d < 90d) -> failed, replays offline, counts as decided coverage.
    fake.serve_short_retention();
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 2).await;

    let (_, short) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(short["latestRun"]["outcome"], "failed");
    assert_eq!(short["latestRun"]["assessment"]["indexesShortRetention"], 1);
    let short_check = short["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, short_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");
    assert_eq!(
        datadog_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    // Run 3: no archive configured -> failed, replays offline.
    fake.serve_no_archives();
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 3).await;

    let (_, no_archive) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(no_archive["latestRun"]["outcome"], "failed");
    assert_eq!(no_archive["latestRun"]["assessment"]["workingArchives"], 0);
    assert!(
        !no_archive["latestRun"]["assessment"]["sourcesWithoutArchive"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let no_archive_check = no_archive["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, no_archive_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");

    // Run 4: zero enabled detection rules and zero active log monitors -> failed, replays offline.
    fake.serve_zero_detection_rules();
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 4).await;

    let (_, zero_rules) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(zero_rules["latestRun"]["outcome"], "failed");
    assert_eq!(
        zero_rules["latestRun"]["assessment"]["enabledDetectionRulesTotal"],
        0
    );
    let zero_rules_check = zero_rules["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, zero_rules_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");

    // Run 5: missing logs_read_archives permission -> insufficient_evidence, degraded health, not covered.
    fake.serve_passing();
    fake.set(
        ARCHIVES_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Missing permission: logs_read_archives"] }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 5).await;

    let (_, denied) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(denied["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(denied["health"], "degraded");
    assert_eq!(denied["permissions"][1]["permission"], "logs_read_archives");
    assert_eq!(denied["permissions"][1]["granted"], false);
    assert_eq!(
        denied["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "unreadable",
            "securityRules": "readable",
            "monitors": "readable",
        })
    );
    assert_eq!(
        denied["latestRun"]["assessment"]["coverageReasons"],
        json!(["missing_permission"])
    );
    let denied_check = denied["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, denied_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    let denied_cov = datadog_coverage_test(&deployment, &operator).await;
    assert_eq!(denied_cov["covers"], false, "{denied_cov}");
    assert_eq!(
        denied_cov["partialReasons"],
        json!(["missing_permission"]),
        "{denied_cov}"
    );
    assert!(
        denied_cov["lastCompleteRunAt"].is_string(),
        "earlier complete run timestamp must be preserved: {denied_cov}"
    );
    assert_eq!(
        denied_cov["unreadScopes"],
        json!([{
            "targetId": "datadoghq.com",
            "targetName": "Datadog US1 (datadoghq.com)",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["missing_permission"],
            "runReason": null,
        }]),
        "{denied_cov}"
    );

    // My work surfaces degraded Datadog health with display name "Datadog".
    let (status, my_work) = get(&deployment, "/api/my-work", &operator).await;
    assert_eq!(status, StatusCode::OK, "{my_work}");
    let attention = my_work["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "connector_attention" && item["id"] == "datadog")
        .expect("datadog connector_attention missing from /api/my-work");
    assert_eq!(attention["title"], "Datadog", "{attention}");

    // Run 6a: unlicensed Cloud SIEM (HTTP 404) + active monitor -> passed, verified, covered.
    fake.serve_cloud_siem_unlicensed();
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 6).await;

    let (_, unlicensed_pass) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(unlicensed_pass["latestRun"]["outcome"], "passed");
    assert_eq!(unlicensed_pass["health"], "verified");
    assert_eq!(
        unlicensed_pass["permissions"][2]["permission"],
        "security_monitoring_rules_read"
    );
    assert_eq!(unlicensed_pass["permissions"][2]["granted"], Value::Null);
    assert_eq!(
        unlicensed_pass["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "not_licensed",
            "monitors": "readable",
        })
    );
    assert_eq!(
        unlicensed_pass["latestRun"]["assessment"]["coverageReasons"],
        json!([])
    );
    let unlicensed_pass_check = unlicensed_pass["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) =
        export_check(&deployment, &operator, &workspace, unlicensed_pass_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");
    let unlicensed_pass_cov = datadog_coverage_test(&deployment, &operator).await;
    assert_eq!(unlicensed_pass_cov["covers"], true, "{unlicensed_pass_cov}");

    // Run 6b: unlicensed Cloud SIEM (HTTP 404) + zero alert monitors -> failed, verified, covered.
    fake.serve_cloud_siem_unlicensed();
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 7).await;

    let (_, unlicensed_fail) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(unlicensed_fail["latestRun"]["outcome"], "failed");
    assert_eq!(unlicensed_fail["health"], "verified");
    assert_eq!(unlicensed_fail["permissions"][2]["granted"], Value::Null);
    assert_eq!(
        unlicensed_fail["latestRun"]["endpointStatus"]["securityRules"],
        "not_licensed"
    );
    assert_eq!(
        unlicensed_fail["latestRun"]["assessment"]["coverageReasons"],
        json!([])
    );
    let unlicensed_fail_check = unlicensed_fail["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) =
        export_check(&deployment, &operator, &workspace, unlicensed_fail_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");
    let unlicensed_fail_cov = datadog_coverage_test(&deployment, &operator).await;
    assert_eq!(unlicensed_fail_cov["covers"], true, "{unlicensed_fail_cov}");

    // Run 6c: unlicensed Log Management indexes (HTTP 404) -> insufficient_evidence
    // (out_of_licence), degraded health, not covered with partialReasons + unreadScopes + preserved
    // lastCompleteRunAt.
    fake.serve_passing();
    fake.set(
        INDEXES_PATH,
        vec![Page::json_status(
            StatusCode::NOT_FOUND,
            json!({ "errors": ["Log Management is not enabled"] }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 8).await;

    let (_, unlicensed_logs) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(
        unlicensed_logs["latestRun"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(unlicensed_logs["health"], "degraded");
    assert_eq!(
        unlicensed_logs["latestRun"]["endpointStatus"],
        json!({
            "indexes": "not_licensed",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "readable",
        })
    );
    assert_eq!(
        unlicensed_logs["latestRun"]["assessment"]["coverageReasons"],
        json!(["out_of_licence"])
    );
    let unlicensed_logs_check = unlicensed_logs["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) =
        export_check(&deployment, &operator, &workspace, unlicensed_logs_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    let unlicensed_logs_cov = datadog_coverage_test(&deployment, &operator).await;
    assert_eq!(
        unlicensed_logs_cov["covers"], false,
        "{unlicensed_logs_cov}"
    );
    assert_eq!(
        unlicensed_logs_cov["partialReasons"],
        json!(["out_of_licence"]),
        "{unlicensed_logs_cov}"
    );
    assert!(
        unlicensed_logs_cov["lastCompleteRunAt"].is_string(),
        "{unlicensed_logs_cov}"
    );
    assert_eq!(
        unlicensed_logs_cov["unreadScopes"],
        json!([{
            "targetId": "datadoghq.com",
            "targetName": "Datadog US1 (datadoghq.com)",
            "kind": "organization",
            "hasRun": true,
            "reasons": ["out_of_licence"],
            "runReason": null,
        }]),
        "{unlicensed_logs_cov}"
    );
}

/// Non-operators get 403, mismatched members get 403, another workspace sees an unconfigured
/// connection byte-identically to none, concurrent leases return 409 datadog_run_in_progress,
/// disconnecting stops manual and scheduled runs while retaining history, and revoked keys mark
/// health revoked without leaking any secret.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permissions_cross_workspace_concurrency_disconnect_schedule_and_secret_redaction() {
    let pool = pool().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(
        &owner,
        fake.origin.clone(),
        api_key_file,
        app_key_file.clone(),
    );

    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let unconfigured = app(&pool, None);

    let priya = sign_in(&pool, &deployment, &owner, "priya", Role::Operator).await;
    let rahul = sign_in(&pool, &deployment, &owner, "rahul", Role::Reviewer).await;
    let tomas = sign_in(&pool, &deployment, &owner, "tomas", Role::Tester).await;
    let ines = sign_in(&pool, &deployment, &owner, "ines", Role::Participant).await;
    let omar = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;

    // Non-operator roles receive 403 on all three Datadog routes without contacting Datadog.
    for (member, cookie) in [("rahul", &rahul), ("tomas", &tomas), ("ines", &ines)] {
        let (status, _) = get(&deployment, "/api/connectors/datadog", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} GET");
        let (status, _) = post(
            &deployment,
            "/api/connectors/datadog/runs",
            cookie,
            json!({ "workspaceId": owner, "memberId": member }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST runs");
        let (status, _) = post(
            &deployment,
            "/api/connectors/datadog/schedule",
            cookie,
            json!({
                "workspaceId": owner,
                "memberId": member,
                "intervalHours": 24,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST schedule");
    }
    assert_eq!(fake.validate_hits(), 0);

    // Mismatched member/workspace in body -> 403 permission_denied.
    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        json!({ "workspaceId": owner, "memberId": "someone-else" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");
    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
        &priya,
        json!({
            "workspaceId": other,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");

    // Cross-workspace isolation: workspace B sees byte-identical responses to an unconfigured app.
    let seen_get = get(&deployment, "/api/connectors/datadog", &omar).await;
    let none_get = get(&unconfigured, "/api/connectors/datadog", &omar).await;
    assert_eq!(seen_get.0, StatusCode::OK);
    assert_eq!(seen_get, none_get);
    assert_eq!(seen_get.1["configured"], false);

    let omar_run = json!({ "workspaceId": other, "memberId": "omar" });
    let seen_run = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &omar,
        omar_run.clone(),
    )
    .await;
    let none_run = post(
        &unconfigured,
        "/api/connectors/datadog/runs",
        &omar,
        omar_run,
    )
    .await;
    assert_eq!(seen_run.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_run.1["error"], "not_found");
    assert_eq!(seen_run, none_run);

    let omar_sched = json!({
        "workspaceId": other,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true,
    });
    let seen_sched = post(
        &deployment,
        "/api/connectors/datadog/schedule",
        &omar,
        omar_sched.clone(),
    )
    .await;
    let none_sched = post(
        &unconfigured,
        "/api/connectors/datadog/schedule",
        &omar,
        omar_sched,
    )
    .await;
    assert_eq!(seen_sched.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_sched.1["error"], "not_found");
    assert_eq!(seen_sched, none_sched);

    // Connector inventory lists Datadog with app key file reference and never leaks keys.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &priya).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "datadog")
        .expect("datadog missing from inventory");
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        app_key_file.display().to_string()
    );
    assert_no_secrets_leaked(&[inventory.to_string()], &[API_KEY, APP_KEY]);

    // Invalid schedule intervals outside 1..=168 are refused with 400.
    for hours in [0, 169] {
        let (status, err) = post(
            &deployment,
            "/api/connectors/datadog/schedule",
            &priya,
            json!({
                "workspaceId": owner,
                "memberId": "priya",
                "intervalHours": hours,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
        assert_eq!(err["error"], "invalid_schedule_interval", "{hours}");
    }

    // Save schedule and verify datadog_schedule_configured event.
    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(
        scheduled["schedule"],
        json!({ "enabled": true, "intervalHours": 24 })
    );
    assert!(scheduled["nextRunAt"].is_string());

    // Concurrent run refusal: active lease returns 409 datadog_run_in_progress.
    sqlx::query(
        "UPDATE datadog_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    let priya_body = json!({ "workspaceId": owner, "memberId": "priya" });
    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "datadog_run_in_progress");

    sqlx::query("UPDATE datadog_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&owner)
        .execute(&pool)
        .await
        .unwrap();

    // Record one manual run before disconnecting.
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &owner, 1).await;
    let (_, before_disconnect) = get(&deployment, "/api/connectors/datadog", &priya).await;
    let first_check_id = before_disconnect["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let hits_before_disconnect = fake.validate_hits();

    // Disconnect stops manual runs, enabling schedule, and scheduled runs while retaining history.
    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/datadog/disconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connector"]["collection"], "disconnected");

    let (_, while_disconnected) = get(&deployment, "/api/connectors/datadog", &priya).await;
    assert_eq!(while_disconnected["disconnected"], true);
    assert_eq!(while_disconnected["nextRunAt"], Value::Null);
    assert_eq!(
        while_disconnected["latestRun"]["checkId"],
        first_check_id.as_str()
    );

    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    sqlx::query(
        "UPDATE datadog_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    let claim = claim_due(&pool, &owner).await.unwrap().unwrap();
    let scheduled_outcome = run_scheduled(&pool, &config, &claim, deadline()).await;
    assert!(matches!(scheduled_outcome, Err(RunError::Disconnected)));
    assert_eq!(fake.validate_hits(), hits_before_disconnect);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM datadog_runs WHERE workspace_id = $1",
            &owner,
        )
        .await,
        1
    );

    // Reconnecting restores manual runs, and refused API key marks health revoked without leaking keys.
    let (status, reconnected) = post(
        &deployment,
        "/api/connectors/inventory/datadog/reconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connector"]["collection"], "connected");

    fake.refuse_api_key();
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &owner, 2).await;

    let (_, after_revoked) = get(&deployment, "/api/connectors/datadog", &priya).await;
    assert_eq!(after_revoked["latestRun"]["failure"], "credentials_refused");
    assert_eq!(
        after_revoked["latestRun"]["endpointStatus"],
        json!({
            "indexes": "unreadable",
            "archives": "unreadable",
            "securityRules": "unreadable",
            "monitors": "unreadable",
        })
    );
    assert_eq!(after_revoked["health"], "revoked");
    for idx in 0..4 {
        assert_eq!(after_revoked["permissions"][idx]["granted"], Value::Null);
    }

    let receipts: Vec<Value> =
        sqlx::query_scalar("SELECT receipt FROM datadog_runs WHERE workspace_id = $1")
            .bind(&owner)
            .fetch_all(&pool)
            .await
            .unwrap();
    let records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&owner)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut haystacks = vec![
        inventory.to_string(),
        after_revoked.to_string(),
        while_disconnected.to_string(),
    ];
    haystacks.extend(receipts.into_iter().map(|value| value.to_string()));
    haystacks.extend(records.into_iter().map(|value| value.to_string()));
    assert_no_secrets_leaked(&haystacks, &[API_KEY, APP_KEY]);
}

/// Disconnecting Datadog prevents the background scheduler loop from claiming or advancing
/// `next_due_at`, and reconnecting allows the due run to fire.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnected_datadog_schedule_leaves_next_due_at_unchanged_until_reconnected() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/datadog/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    sqlx::query(
        "UPDATE datadog_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let before_due: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM datadog_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();

    let worker = tokio::spawn(schedule(pool.clone(), config.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    worker.abort();

    let (after_due, lease_until): (DateTime<Utc>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT next_due_at, lease_until
         FROM datadog_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_due, before_due);
    assert_eq!(lease_until, None);
    assert_eq!(fake.validate_hits(), 0);

    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/datadog/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let worker = tokio::spawn(schedule(pool.clone(), config));
    recorded_datadog_runs(&pool, &workspace, 1).await;
    worker.abort();

    let after_reconnect_due: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM datadog_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(after_reconnect_due > before_due);
    let (_, after_run) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(after_run["latestRun"]["trigger"], "scheduled");
}

/// On a restored installation whose collection is paused, POST /api/connectors/datadog/runs
/// refuses with 409 collection_paused and the background scheduler claims nothing.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restored_install_pauses_datadog_runs_and_schedule_claims() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&base_url, "oc_dd_pause", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let fake = FakeDatadog::start().await;
        fake.serve_passing();
        let (_dir, api_key_file, app_key_file) = key_files();
        let config = Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);
        let deployment = app(&pool, None).layer(Extension(config));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

        sqlx::query(
            "INSERT INTO datadog_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 6, true, '2026-01-01T00:00:00Z', 'priya')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let backup_taken_at: DateTime<Utc> = "2026-12-06T18:30:00Z".parse().unwrap();
        let mut tx = pool.begin().await.unwrap();
        installation_identity::mark_restored(&mut tx, backup_taken_at, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let reconciled = installation_identity::reconcile_on_startup(&pool, ROUTER_ORIGIN)
            .await
            .unwrap();
        assert!(reconciled.collection_paused);

        let (status, err) = post(
            &deployment,
            "/api/connectors/datadog/runs",
            &operator,
            json!({ "workspaceId": workspace, "memberId": "priya" }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{err}");
        assert_eq!(err["error"], "collection_paused");
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        assert_eq!(fake.validate_hits(), 0);
    })
    .await;
}

/// Pagination gaps report `truncated`, and single-endpoint failures on monitors or Cloud SIEM
/// detection rules leave the sibling endpoint `readable` with zero observed items on
/// `GET /api/connectors/datadog`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn datadog_endpoint_status_truncated_and_single_detection_endpoint_failures() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, MIN_LOG_RETENTION_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let sec_page_1 = "/api/v2/security_monitoring/rules?page%5Bsize%5D=100&page%5Bnumber%5D=1";
    let mon_page_1 = "/api/v1/monitor?page=1&page_size=100";

    // Run 1: monitors pagination gap (`truncated`) while Cloud SIEM rules stay `readable` with 0 rules.
    let page0_monitors: Vec<Value> = (1..=100)
        .map(|id| {
            let monitor_type = if id == 1 { "log alert" } else { "metric alert" };
            monitor(
                id,
                &format!("Monitor {id}"),
                monitor_type,
                Some(2),
                json!({}),
            )
        })
        .collect();
    fake.serve_passing();
    fake.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(vec![], Some(0), Some(0)))],
    );
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!(page0_monitors))]);
    fake.set(
        mon_page_1,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["monitors page 1 unavailable"] }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 1).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "truncated",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["pagination_gap"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(
        conn["permissions"][2]["permission"],
        "security_monitoring_rules_read"
    );
    assert_eq!(conn["permissions"][2]["granted"], true);
    assert_eq!(conn["permissions"][3]["permission"], "monitors_read");
    assert_eq!(conn["permissions"][3]["granted"], true);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 2: monitors-only page-0 failure (`unreadable`) while Cloud SIEM rules stay `readable`
    // with 0 rules and the run itself does not fail.
    fake.serve_passing();
    fake.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(vec![], Some(0), Some(0)))],
    );
    fake.set(
        MONITORS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["monitors unavailable"] }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 2).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "unreadable",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["source_unavailable"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(conn["permissions"][2]["granted"], true);
    assert_eq!(conn["permissions"][3]["granted"], Value::Null);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 3: Cloud SIEM detection rules pagination gap (`truncated`) while monitors stay
    // `readable` with 0 monitors.
    let page0_rules: Vec<Value> = (0..100)
        .map(|idx| {
            security_rule(
                &format!("rule-{idx:03}"),
                &format!("Rule {idx:03}"),
                true,
                false,
                "log_detection",
                "high",
            )
        })
        .collect();
    let page0_rules_body = security_rules_page(page0_rules, Some(150), Some(150));
    fake.serve_passing();
    fake.set(SECURITY_RULES_FIRST_PAGE, vec![Page::ok(page0_rules_body)]);
    fake.set(
        sec_page_1,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["security rules page 1 unavailable"] }),
        )],
    );
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 3).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "truncated",
            "monitors": "readable",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["pagination_gap"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(conn["permissions"][2]["granted"], true);
    assert_eq!(conn["permissions"][3]["granted"], true);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 4: Cloud SIEM detection-rules-only page-0 failure (`unreadable`) while monitors stay
    // `readable` with 0 monitors and the run itself does not fail.
    fake.serve_passing();
    fake.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["security rules unavailable"] }),
        )],
    );
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 4).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "unreadable",
            "monitors": "readable",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["source_unavailable"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(conn["permissions"][2]["granted"], Value::Null);
    assert_eq!(conn["permissions"][3]["granted"], true);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
}
