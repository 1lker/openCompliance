//! End-to-end tests for Google Workspace Alert Center timely triage
//! (`google-workspace.alert-center-alerts-triaged@1`) through the real router and PostgreSQL
//! against synthetic Google endpoints.

use std::{
    collections::HashMap,
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::Query,
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{TimeDelta, Utc};
use open_compliance_core::test_support::rsa_private_key_pem;
use open_compliance_google_workspace::{
    Directory,
    alert_center::{ALERT_CENTER_SCOPE, AlertCenterClient},
    oauth::OAuth,
};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::{
    fake_google::{self, REFRESH, User, policy},
    unattended::{BASE, Client, ORIGIN, Seen, force_due, sign_in},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{AlertCenterConfig, Config, grant::TokenSeal},
    google_schedule,
    server_secret::EncryptionSecret,
};

const ALERT_CENTER_RULE: &str = "google-workspace.alert-center-alerts-triaged";
const ALL_USERS_RULE: &str = "google-workspace.all-users-2sv";
const ENFORCEMENT_RULE: &str = "google-workspace.2sv-enforced-policy";
const SUPER_ADMIN_COUNT_RULE: &str = "google-workspace.super-admin-count";
const MOCK_BEARER_TOKEN: &str = "ya29.alert-center-e2e-secret-token";

#[derive(Clone)]
enum MockAlertMode {
    Pages(Vec<Value>),
    Forbidden,
    Quota503Always,
    TruncatedLoop,
}

struct MockAlertState {
    mode: MockAlertMode,
}

async fn serve_mock_alert_center(state: Arc<Mutex<MockAlertState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/token",
            post(async || {
                Json(json!({
                    "access_token": MOCK_BEARER_TOKEN,
                    "token_type": "Bearer",
                    "expires_in": 3600
                }))
            }),
        )
        .route(
            "/v1beta1/alerts",
            get(
                move |headers: HeaderMap, Query(params): Query<HashMap<String, String>>| {
                    let state = Arc::clone(&state);
                    async move {
                        assert_eq!(
                            headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok()),
                            Some(format!("Bearer {MOCK_BEARER_TOKEN}").as_str())
                        );
                        assert_eq!(
                            params.get("customerId").map(String::as_str),
                            Some("01abc"),
                            "Alert Center requests must strip the leading C from C01abc"
                        );
                        let mode = state.lock().unwrap().mode.clone();
                        match mode {
                            MockAlertMode::Pages(pages) => {
                                let idx = params
                                    .get("pageToken")
                                    .and_then(|token| token.strip_prefix("page-"))
                                    .and_then(|num| num.parse::<usize>().ok())
                                    .unwrap_or(0);
                                let body = pages
                                    .get(idx)
                                    .cloned()
                                    .unwrap_or_else(|| json!({ "alerts": [] }));
                                Json(body).into_response()
                            }
                            MockAlertMode::Forbidden => (
                                StatusCode::FORBIDDEN,
                                Json(json!({
                                    "error": {
                                        "code": 403,
                                        "status": "PERMISSION_DENIED",
                                        "details": [{ "reason": "SERVICE_DISABLED" }]
                                    }
                                })),
                            )
                                .into_response(),
                            MockAlertMode::Quota503Always => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({
                                    "error": { "code": 503, "message": "Quota exceeded" }
                                })),
                            )
                                .into_response(),
                            MockAlertMode::TruncatedLoop => match params
                                .get("pageToken")
                                .map(String::as_str)
                            {
                                None => Json(json!({
                                    "alerts": [{
                                        "customerId": "01abc",
                                        "alertId": "trunc-1",
                                        "createTime": (Utc::now() - TimeDelta::hours(1)).to_rfc3339(),
                                        "metadata": { "status": "CLOSED", "severity": "HIGH" }
                                    }],
                                    "nextPageToken": "stuck-token"
                                }))
                                .into_response(),
                                Some("stuck-token") => Json(json!({
                                    "alerts": [],
                                    "nextPageToken": "stuck-token"
                                }))
                                .into_response(),
                                other => panic!("unexpected pageToken {other:?}"),
                            },
                        }
                    }
                },
            ),
        );
    tokio::spawn(axum::serve(listener, app).into_future());
    base
}

fn write_sa_key_file(dir: &TempDir) -> std::path::PathBuf {
    let key_pem = std::str::from_utf8(rsa_private_key_pem()).unwrap();
    let path = dir.path().join("alert-center-sa.json");
    std::fs::write(
        &path,
        json!({
            "type": "service_account",
            "client_email": "alert-center@northwind.iam.gserviceaccount.com",
            "private_key": key_pem,
        })
        .to_string(),
    )
    .unwrap();
    path
}

fn alert_json(id: &str, hours_ago: i64, status: &str, severity: &str, deleted: bool) -> Value {
    let created = (Utc::now() - TimeDelta::hours(hours_ago))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    json!({
        "customerId": "01abc",
        "alertId": id,
        "createTime": created,
        "updateTime": created,
        "source": "Gmail phishing",
        "type": "User reported phishing",
        "deleted": deleted,
        "metadata": {
            "status": status,
            "severity": severity,
            "assignee": "soc@northwind.example",
            "updateTime": created
        }
    })
}

struct Setup {
    pool: PgPool,
    state: AppState,
    config: Arc<Config>,
    app: Router,
    client: Client,
    workspace: String,
    operator: String,
    _tempdir: TempDir,
}

async fn setup_with_alert_center(alert_state: Option<Arc<Mutex<MockAlertState>>>) -> Setup {
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL")
            .await;
    let state = AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    };
    let workspace = access::random_token().unwrap()[..32].to_owned();
    let directory = Arc::new(Mutex::new(fake_google::Directory {
        consent_scopes: fake_google::all_scopes(),
        ..Default::default()
    }));
    {
        let mut google = directory.lock().unwrap();
        google.add_admin("1001", User::default());
        google.add_admin("1002", User::default());
        google.policies = vec![policy("root", Some("2026-01-15T00:00:00Z"))];
    }

    let tempdir = tempfile::tempdir().unwrap();
    let alert_center_cfg = match alert_state {
        Some(mock_state) => {
            let ac_base = serve_mock_alert_center(mock_state).await;
            let key_path = write_sa_key_file(&tempdir);
            let ac_client = AlertCenterClient::with_endpoints(
                Url::parse(&format!("{ac_base}/")).unwrap(),
                Url::parse(&format!("{ac_base}/token")).unwrap(),
            )
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1))
            .with_page_size(Some(1));
            Some(AlertCenterConfig::new(
                key_path,
                "alerts-admin@northwind.example".to_owned(),
                ac_client,
            ))
        }
        None => None,
    };

    let base = fake_google::serve(directory).await;
    let oauth = OAuth::new("fixture", &format!("{ORIGIN}{BASE}/callback"))
        .unwrap()
        .with_endpoints(&format!("{base}/token"), &format!("{base}/revoke"))
        .unwrap();
    let config = Arc::new(
        Config::synthetic(
            workspace.clone(),
            "/run/secrets/google_client_secret",
            oauth,
            Directory::with_endpoint(Url::parse(&format!("{base}/")).unwrap())
                .unwrap()
                .with_backoff_unit(Duration::from_millis(1)),
            Some(TokenSeal::new(&EncryptionSecret::from_bytes(
                &[9; SHA256_OUTPUT_LEN],
            ))),
        )
        .with_alert_center(alert_center_cfg),
    );
    let app = crate::app(state.clone(), Path::new("unused")).layer(axum::Extension(config.clone()));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let client = Client {
        app: app.clone(),
        seen: Seen::default(),
    };
    Setup {
        pool,
        state,
        config,
        app,
        client,
        workspace,
        operator,
        _tempdir: tempdir,
    }
}

impl Setup {
    async fn set_setting(&self, rule: &str, key: &str, body: Value) {
        let (status, response) = self
            .client
            .send(
                "PUT",
                &format!("/api/test-catalog/{rule}/settings/{key}"),
                &self.operator,
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{rule} {key}: {response}");
    }

    async fn latest(&self, rule: &str) -> (String, String, Value) {
        sqlx::query_as::<_, (String, String, sqlx::types::Json<Value>)>(
            "SELECT record.check_id, checks.status::text, record.record
             FROM connector_check_records record
             JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
             WHERE record.workspace_id = $1 AND record.rule_id = $2
             ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
        )
        .bind(&self.workspace)
        .bind(rule)
        .fetch_one(&self.pool)
        .await
        .map(|(id, outcome, record)| (id, outcome, record.0))
        .unwrap()
    }

    async fn replay(&self, check: &str) -> crate::connector_contract::portable::Verification {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("/api/checks/{check}/connector-record"))
                    .header(header::COOKIE, &self.operator)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "workspaceId": self.workspace }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let digest = response
            .headers()
            .get("x-content-sha256")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        self.client.seen.clone().write_all(&bytes).unwrap();
        crate::connector_contract::portable::verify_judged(
            bytes.as_ref(),
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap()
    }

    async fn run_scheduled(&self) {
        force_due(&self.pool, &self.workspace).await;
        assert!(
            google_schedule::run_once(&self.state, &self.config)
                .await
                .unwrap()
        );
    }
}

#[test]
fn config_from_settings_validates_opt_in_alert_center_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("client-secret");
    std::fs::write(&secret, "fixture-client-secret\n").unwrap();
    let sa_key = write_sa_key_file(&dir);
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();

    let lookup = |entries: &[(&str, String)]| {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    let base = vec![
        ("OPEN_COMPLIANCE_GOOGLE_WORKSPACE", "northwind".to_owned()),
        ("OPEN_COMPLIANCE_GOOGLE_CUSTOMER", "C01abc".to_owned()),
        ("OPEN_COMPLIANCE_GOOGLE_CLIENT_ID", "client-id".to_owned()),
        (
            "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
            secret.display().to_string(),
        ),
    ];

    // Without Alert Center env vars: succeeds with alert_center = None.
    let read_base = lookup(&base);
    let cfg = Config::from_settings(&policy, true, &read_base)
        .unwrap()
        .unwrap();
    assert!(cfg.alert_center().is_none());

    // With both Alert Center env vars: succeeds with alert_center = Some(_).
    let mut with_ac = base.clone();
    with_ac.push((
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
        sa_key.display().to_string(),
    ));
    with_ac.push((
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN",
        "alerts-admin@northwind.example".to_owned(),
    ));
    let read_with_ac = lookup(&with_ac);
    let cfg_with_ac = Config::from_settings(&policy, true, &read_with_ac)
        .unwrap()
        .unwrap();
    assert!(cfg_with_ac.alert_center().is_some());

    // Half-configured Alert Center (only file or only admin) is rejected.
    let mut only_file = base.clone();
    only_file.push((
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
        sa_key.display().to_string(),
    ));
    let read_only_file = lookup(&only_file);
    assert!(Config::from_settings(&policy, true, &read_only_file).is_err());

    let mut only_admin = base.clone();
    only_admin.push((
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN",
        "alerts-admin@northwind.example".to_owned(),
    ));
    let read_only_admin = lookup(&only_admin);
    assert!(Config::from_settings(&policy, true, &read_only_admin).is_err());

    // Malformed delegated admin email is rejected.
    let mut bad_admin = base.clone();
    bad_admin.push((
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
        sa_key.display().to_string(),
    ));
    bad_admin.push((
        "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN",
        "not-an-email".to_owned(),
    ));
    let read_bad_admin = lookup(&bad_admin);
    assert!(Config::from_settings(&policy, true, &read_bad_admin).is_err());

    // Alert Center env vars set without core Google Workspace vars are rejected.
    let ac_alone = vec![
        (
            "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
            sa_key.display().to_string(),
        ),
        (
            "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN",
            "alerts-admin@northwind.example".to_owned(),
        ),
    ];
    let read_ac_alone = lookup(&ac_alone);
    assert!(Config::from_settings(&policy, true, &read_ac_alone).is_err());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_service_account_degrades_only_alert_center_check_and_leaves_existing_rules_intact()
{
    let setup = setup_with_alert_center(None).await;
    setup
        .set_setting(
            SUPER_ADMIN_COUNT_RULE,
            "break_glass_accounts",
            json!({ "state": "none" }),
        )
        .await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);

    // Existing Google Workspace checks pass undisturbed and connection health stays verified.
    assert_eq!(setup.latest(ALL_USERS_RULE).await.1, "passed");
    assert_eq!(setup.latest(ENFORCEMENT_RULE).await.1, "passed");
    assert_eq!(setup.latest(SUPER_ADMIN_COUNT_RULE).await.1, "passed");
    let (status_code, status_body) = setup
        .client
        .send("GET", &format!("{BASE}/status"), &setup.operator, None)
        .await;
    assert_eq!(status_code, StatusCode::OK);
    assert_eq!(status_body["health"], "verified");

    // Only Alert Center degrades cleanly to insufficient_evidence naming missing_permission.
    let (check_id, outcome, record) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
    let gap_text: String = record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["detail"].as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(gap_text.contains(ALERT_CENTER_SCOPE), "{gap_text}");
    assert_eq!(
        setup.replay(&check_id).await.outcome.as_str(),
        "insufficient_evidence"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn alert_center_triage_pass_fail_empty_severity_errors_replay_rbac_and_isolation() {
    let mock_state = Arc::new(Mutex::new(MockAlertState {
        mode: MockAlertMode::Pages(vec![
            json!({
                "alerts": [
                    alert_json("a-recent-high", 2, "NOT_STARTED", "HIGH", false),
                    alert_json("a-deleted-old", 200, "NOT_STARTED", "HIGH", true)
                ],
                "nextPageToken": "page-1"
            }),
            json!({
                "alerts": [
                    alert_json("a-closed-high", 100, "CLOSED", "HIGH", false),
                    alert_json("a-recent-med-ip", 10, "IN_PROGRESS", "MEDIUM", false)
                ]
            }),
        ]),
    }));
    let setup = setup_with_alert_center(Some(Arc::clone(&mock_state))).await;

    // 1. Unset operator SLAs -> insufficient_evidence with setting_not_set + offline replay.
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (unset_id, unset_outcome, unset_record) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(unset_outcome, "insufficient_evidence");
    assert_eq!(
        unset_record["coverage"]["reasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        setup.replay(&unset_id).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // 2. Non-operator roles (reviewer, tester, participant) get 403 on settings & connector routes.
    for (member_id, role) in [
        ("rev-1", Role::Reviewer),
        ("test-1", Role::Tester),
        ("part-1", Role::Participant),
    ] {
        let cookie = sign_in(&setup.pool, &setup.app, &setup.workspace, member_id, role).await;
        let (code, body) = setup
            .client
            .send(
                "PUT",
                &format!("/api/test-catalog/{ALERT_CENTER_RULE}/settings/min_severity"),
                &cookie,
                Some(
                    json!({ "state": "operator", "value": { "kind": "label", "label": "medium" } }),
                ),
            )
            .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{role:?}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{role:?}");

        let (start_code, start_body) = setup
            .client
            .send("POST", &format!("{BASE}/start"), &cookie, None)
            .await;
        assert_eq!(start_code, StatusCode::FORBIDDEN, "{role:?}: {start_body}");
        assert_eq!(start_body["error"], "role_not_allowed", "{role:?}");
    }

    // 3. Configure SLAs (with uppercase input normalized to lowercase) and run scheduled pass.
    setup
        .set_setting(
            ALERT_CENTER_RULE,
            "min_severity",
            json!({ "state": "operator", "value": { "kind": "label", "label": "MEDIUM" } }),
        )
        .await;
    setup
        .set_setting(
            ALERT_CENTER_RULE,
            "high_severity_triage_sla_hours",
            json!({ "state": "operator", "value": { "kind": "label", "label": "4" } }),
        )
        .await;
    setup
        .set_setting(
            ALERT_CENTER_RULE,
            "medium_severity_triage_sla_hours",
            json!({ "state": "operator", "value": { "kind": "label", "label": "24" } }),
        )
        .await;
    setup
        .set_setting(
            ALERT_CENTER_RULE,
            "max_in_progress_hours",
            json!({ "state": "operator", "value": { "kind": "label", "label": "48" } }),
        )
        .await;
    let (sched_code, _) = setup
        .client
        .send(
            "PUT",
            &format!("{BASE}/schedule"),
            &setup.operator,
            Some(json!({ "intervalHours": 24, "enabled": true })),
        )
        .await;
    assert_eq!(sched_code, StatusCode::OK);
    setup.run_scheduled().await;

    let (pass_id, pass_outcome, pass_record) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(pass_outcome, "passed", "{pass_record}");
    assert_eq!(setup.replay(&pass_id).await.outcome.as_str(), "passed");

    // 4. Cross-workspace operator reads are denied with 404 byte-identical to missing check.
    let foreign_ws = access::random_token().unwrap()[..32].to_owned();
    let foreign_op = sign_in(
        &setup.pool,
        &setup.app,
        &foreign_ws,
        "other-op",
        Role::Operator,
    )
    .await;
    let foreign_get = setup
        .app
        .clone()
        .oneshot(
            Request::get(format!("/api/checks/{pass_id}"))
                .header(header::COOKIE, &foreign_op)
                .header(header::ORIGIN, ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let missing_get = setup
        .app
        .clone()
        .oneshot(
            Request::get("/api/checks/google-alert-center-triage-0000000000000000")
                .header(header::COOKIE, &foreign_op)
                .header(header::ORIGIN, ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign_get.status(), StatusCode::NOT_FOUND);
    assert_eq!(missing_get.status(), StatusCode::NOT_FOUND);
    let foreign_get_bytes = to_bytes(foreign_get.into_body(), 1 << 20).await.unwrap();
    let missing_get_bytes = to_bytes(missing_get.into_body(), 1 << 20).await.unwrap();
    assert_eq!(foreign_get_bytes, missing_get_bytes);

    let foreign_export = setup
        .app
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{pass_id}/connector-record"))
                .header(header::COOKIE, &foreign_op)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "workspaceId": foreign_ws }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let missing_export = setup
        .app
        .clone()
        .oneshot(
            Request::post(
                "/api/checks/google-alert-center-triage-0000000000000000/connector-record",
            )
            .header(header::COOKIE, &foreign_op)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "workspaceId": foreign_ws }).to_string()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign_export.status(), StatusCode::NOT_FOUND);
    assert_eq!(missing_export.status(), StatusCode::NOT_FOUND);
    let foreign_export_bytes = to_bytes(foreign_export.into_body(), 1 << 20).await.unwrap();
    let missing_export_bytes = to_bytes(missing_export.into_body(), 1 << 20).await.unwrap();
    assert_eq!(foreign_export_bytes, missing_export_bytes);

    // 5. Overdue NOT_STARTED alert -> failed + offline replay.
    mock_state.lock().unwrap().mode = MockAlertMode::Pages(vec![json!({
        "alerts": [alert_json("a-overdue-ns", 12, "NOT_STARTED", "HIGH", false)]
    })]);
    setup.run_scheduled().await;
    let (fail_ns_id, fail_ns_outcome, _) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(fail_ns_outcome, "failed");
    assert_eq!(setup.replay(&fail_ns_id).await.outcome.as_str(), "failed");

    // 6. Overdue IN_PROGRESS alert past max_in_progress_hours -> failed + offline replay.
    mock_state.lock().unwrap().mode = MockAlertMode::Pages(vec![json!({
        "alerts": [alert_json("a-overdue-ip", 60, "IN_PROGRESS", "MEDIUM", false)]
    })]);
    setup.run_scheduled().await;
    let (fail_ip_id, fail_ip_outcome, _) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(fail_ip_outcome, "failed");
    assert_eq!(setup.replay(&fail_ip_id).await.outcome.as_str(), "failed");

    // 7. Open alert with empty metadata.severity ("") -> insufficient_evidence while unset,
    //    fails under treat-as-high, passes under exclude.
    mock_state.lock().unwrap().mode = MockAlertMode::Pages(vec![json!({
        "alerts": [alert_json("a-empty-sev", 10, "NOT_STARTED", "", false)]
    })]);
    setup.run_scheduled().await;
    let (empty_ie_id, empty_ie_outcome, empty_ie_record) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(empty_ie_outcome, "insufficient_evidence");
    assert_eq!(
        empty_ie_record["blockingSettings"],
        json!(["empty_severity_policy"])
    );
    assert_eq!(
        setup.replay(&empty_ie_id).await.outcome.as_str(),
        "insufficient_evidence"
    );

    setup
        .set_setting(
            ALERT_CENTER_RULE,
            "empty_severity_policy",
            json!({ "state": "operator", "value": { "kind": "label", "label": "treat-as-high" } }),
        )
        .await;
    setup.run_scheduled().await;
    let (empty_fail_id, empty_fail_outcome, _) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(empty_fail_outcome, "failed");
    assert_eq!(
        setup.replay(&empty_fail_id).await.outcome.as_str(),
        "failed"
    );

    setup
        .set_setting(
            ALERT_CENTER_RULE,
            "empty_severity_policy",
            json!({ "state": "operator", "value": { "kind": "label", "label": "exclude" } }),
        )
        .await;
    setup.run_scheduled().await;
    let (empty_pass_id, empty_pass_outcome, _) = setup.latest(ALERT_CENTER_RULE).await;
    assert_eq!(empty_pass_outcome, "passed");
    assert_eq!(
        setup.replay(&empty_pass_id).await.outcome.as_str(),
        "passed"
    );

    // 8. HTTP 403, HTTP 503 beyond retry budget, and truncated nextPageToken -> insufficient_evidence.
    for (mode, expected_reason) in [
        (MockAlertMode::Forbidden, "missing_permission"),
        (MockAlertMode::Quota503Always, "rate_limit"),
        (MockAlertMode::TruncatedLoop, "pagination_gap"),
    ] {
        mock_state.lock().unwrap().mode = mode;
        setup.run_scheduled().await;
        let (err_id, err_outcome, err_record) = setup.latest(ALERT_CENTER_RULE).await;
        assert_eq!(err_outcome, "insufficient_evidence");
        assert_eq!(err_record["coverage"]["reasons"], json!([expected_reason]));
        assert_eq!(
            setup.replay(&err_id).await.outcome.as_str(),
            "insufficient_evidence"
        );
    }

    // 9. Verify zero private keys or bearer tokens leaked into any HTTP response or stored record.
    let responses = setup.client.seen.0.lock().unwrap().clone();
    assert!(!responses.is_empty());
    let private_pem = std::str::from_utf8(rsa_private_key_pem()).unwrap();
    let pem_snippet = &private_pem[..40];
    for secret in [
        REFRESH,
        MOCK_BEARER_TOKEN,
        "BEGIN PRIVATE KEY",
        pem_snippet,
        "fixture-client-secret",
    ] {
        assert!(
            !responses
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{secret} leaked into response or export"
        );
    }
    let stored_records: Vec<String> = sqlx::query_scalar(
        "SELECT record::text FROM connector_check_records WHERE workspace_id = $1 AND rule_id = $2",
    )
    .bind(&setup.workspace)
    .bind(ALERT_CENTER_RULE)
    .fetch_all(&setup.pool)
    .await
    .unwrap();
    assert!(!stored_records.is_empty());
    for raw in &stored_records {
        assert!(!raw.contains(MOCK_BEARER_TOKEN));
        assert!(!raw.contains("BEGIN PRIVATE KEY"));
        assert!(!raw.contains(pem_snippet));
    }
}
