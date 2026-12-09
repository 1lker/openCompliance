//! End-to-end tests for Google Workspace system-defined security alert notifications
//! (`google-workspace.system-alert-notifications@1`, IAN-517) through the real router and
//! PostgreSQL against synthetic Google.

use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_google_workspace::{
    Directory, POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE, oauth::OAuth,
};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use super::{
    fake_google::{self, REFRESH, User, policy, system_alert_policy},
    unattended::{BASE, Client, ORIGIN, Seen, force_due, sign_in},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{Config, grant::TokenSeal},
    google_schedule,
    server_secret::EncryptionSecret,
};

const SYSTEM_ALERTS_RULE: &str = "google-workspace.system-alert-notifications";
const ALL_USERS_RULE: &str = "google-workspace.all-users-2sv";

struct Setup {
    pool: PgPool,
    state: AppState,
    config: Arc<Config>,
    app: Router,
    client: Client,
    directory: fake_google::Shared,
    workspace: String,
    operator: String,
}

async fn setup() -> Setup {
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
        google.system_alert_policies = vec![
            system_alert_policy(
                "suspicious-login",
                "Suspicious login",
                "ACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(&["CISO@Northwind.Example"]),
            ),
            system_alert_policy(
                "leaked-password",
                "Leaked password",
                "ACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(&["soc@northwind.example"]),
            ),
            system_alert_policy(
                "primary-admin-changed",
                "Primary admin changed",
                "ACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(&["security@northwind.example"]),
            ),
        ];
    }

    let base = fake_google::serve(directory.clone()).await;
    let oauth = OAuth::new("fixture", &format!("{ORIGIN}{BASE}/callback"))
        .unwrap()
        .with_endpoints(&format!("{base}/token"), &format!("{base}/revoke"))
        .unwrap();
    let config = Arc::new(Config::synthetic(
        workspace.clone(),
        "/run/secrets/google_client_secret",
        oauth,
        Directory::with_endpoint(Url::parse(&format!("{base}/")).unwrap())
            .unwrap()
            .with_backoff_unit(std::time::Duration::from_millis(1)),
        Some(TokenSeal::new(&EncryptionSecret::from_bytes(
            &[9; SHA256_OUTPUT_LEN],
        ))),
    ));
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
        directory,
        workspace,
        operator,
    }
}

impl Setup {
    async fn set_setting(&self, key: &str, body: Value) -> (StatusCode, Value) {
        self.client
            .send(
                "PUT",
                &format!("/api/test-catalog/{SYSTEM_ALERTS_RULE}/settings/{key}"),
                &self.operator,
                Some(body),
            )
            .await
    }

    async fn enable_schedule(&self) {
        let (status, response) = self
            .client
            .send(
                "PUT",
                &format!("{BASE}/schedule"),
                &self.operator,
                Some(json!({ "intervalHours": 24, "enabled": true })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
    }

    async fn run_scheduled(&self) {
        force_due(&self.pool, &self.workspace).await;
        assert!(
            google_schedule::run_once(&self.state, &self.config)
                .await
                .unwrap()
        );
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

    fn assert_no_secret_leaked(&self) {
        let responses = self.client.seen.0.lock().unwrap().clone();
        assert!(!responses.is_empty());
        for secret in [
            REFRESH,
            "fixture-access",
            "consent-code",
            "fixture-client-secret",
        ] {
            assert!(
                !responses
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{secret} leaked into response or export"
            );
        }
    }
}

fn gap_detail(record: &Value) -> String {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|obs| {
            obs["key"]
                .as_str()
                .unwrap_or_default()
                .starts_with("evidence-gap")
        })
        .filter_map(|obs| obs["detail"].as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn system_alert_notifications_covers_pass_fail_incomplete_replay_and_catalog_links() {
    let setup = setup().await;

    // 1. Test catalog entry reuses POLICY_SCOPE only, pins to incident-response and
    // logging-and-monitoring, and keeps direct requirements empty (narrow ISM-0123 scope).
    let (status, catalog_detail) = setup
        .client
        .send(
            "GET",
            &format!("/api/test-catalog/{SYSTEM_ALERTS_RULE}"),
            &setup.operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{catalog_detail}");
    assert_eq!(
        catalog_detail["entry"]["permissions"],
        json!([POLICY_SCOPE])
    );
    assert_eq!(catalog_detail["entry"]["requirements"], json!([]));
    let starter_ids: Vec<&str> = catalog_detail["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|ctrl| ctrl["entryId"].as_str())
        .collect();
    assert!(
        starter_ids.contains(&"incident-response"),
        "{starter_ids:?}"
    );
    assert!(
        starter_ids.contains(&"logging-and-monitoring"),
        "{starter_ids:?}"
    );

    // 2. Consent with unset required_alert_rules -> insufficient_evidence with setting_not_set.
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (unset_check, outcome, record) = setup.latest(SYSTEM_ALERTS_RULE).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["setting_not_set"]));
    assert_eq!(record["blockingSettings"], json!(["required_alert_rules"]));
    assert_eq!(
        setup.replay(&unset_check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    // Multi-page pagination with empty page ran against synthetic Google.
    assert!(
        setup
            .directory
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|req| req == "system-alerts:from-2"),
        "expected multi-page rule.system_defined_alerts pagination"
    );

    setup.enable_schedule().await;

    // 3. Configure required_alert_rules (normalized: trimmed, lowercased, deduplicated, sorted)
    // and approved_recipients (domain/email allowlist); invalid recipient is rejected with 400.
    let (bad_status, _) = setup
        .set_setting(
            "approved_recipients",
            json!({
                "state": "operator",
                "value": { "kind": "names", "names": ["not-an-email-or-domain"] }
            }),
        )
        .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    let (ok_req, req_resp) = setup
        .set_setting(
            "required_alert_rules",
            json!({
                "state": "operator",
                "value": {
                    "kind": "names",
                    "names": ["  Suspicious Login  ", "leaked password", "SUSPICIOUS LOGIN", "primary-admin-changed"]
                }
            }),
        )
        .await;
    assert_eq!(ok_req, StatusCode::OK, "{req_resp}");

    let (ok_rec, rec_resp) = setup
        .set_setting(
            "approved_recipients",
            json!({
                "state": "operator",
                "value": {
                    "kind": "names",
                    "names": ["  CISO@Northwind.Example ", "northwind.example"]
                }
            }),
        )
        .await;
    assert_eq!(ok_rec, StatusCode::OK, "{rec_resp}");

    // 4. Acceptance 1a: all required rules ACTIVE + ENABLED + matching allowlist -> passed.
    setup.run_scheduled().await;
    let (pass_check, outcome, record) = setup.latest(SYSTEM_ALERTS_RULE).await;
    assert_eq!(outcome, "passed", "{record}");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(setup.replay(&pass_check).await.outcome.as_str(), "passed");

    // 5. Acceptance 1b-1e: each failing configuration fails and replays offline as failed.
    let failing_cases: [(&str, Value); 4] = [
        (
            "inactive",
            system_alert_policy(
                "suspicious-login",
                "Suspicious login",
                "INACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(&["ciso@northwind.example"]),
            ),
        ),
        (
            "disabled-alert-center",
            system_alert_policy(
                "suspicious-login",
                "Suspicious login",
                "ACTIVE",
                "DISABLED",
                Some("HIGH"),
                Some(&["ciso@northwind.example"]),
            ),
        ),
        (
            "empty-recipients",
            system_alert_policy(
                "suspicious-login",
                "Suspicious login",
                "ACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(&[]),
            ),
        ),
        (
            "unapproved-recipient",
            system_alert_policy(
                "suspicious-login",
                "Suspicious login",
                "ACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(&["someone@external.example"]),
            ),
        ),
    ];

    for (label, mutated) in failing_cases {
        setup.directory.lock().unwrap().system_alert_policies[0] = mutated;
        setup.run_scheduled().await;
        let (fail_check, outcome, _) = setup.latest(SYSTEM_ALERTS_RULE).await;
        assert_eq!(outcome, "failed", "{label}");
        assert_eq!(setup.replay(&fail_check).await.outcome.as_str(), "failed");
    }

    // Restore passing rule.
    setup.directory.lock().unwrap().system_alert_policies[0] = system_alert_policy(
        "suspicious-login",
        "Suspicious login",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        Some(&["ciso@northwind.example"]),
    );

    // 6. Acceptance 2: 403 refusal, 429 past retry budget, cross-customer mismatch, and truncated
    // nextPageToken all yield insufficient_evidence (never pass) without breaking all-users-2sv.
    for (refusal, expected_reason) in [
        (StatusCode::FORBIDDEN, "missing_permission"),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limit"),
    ] {
        setup.directory.lock().unwrap().system_alert_refusal = Some(refusal);
        setup.run_scheduled().await;
        let (check, outcome, record) = setup.latest(SYSTEM_ALERTS_RULE).await;
        assert_eq!(outcome, "insufficient_evidence", "{refusal}");
        assert_eq!(record["coverage"]["reasons"], json!([expected_reason]));
        assert_eq!(
            setup.replay(&check).await.outcome.as_str(),
            "insufficient_evidence"
        );
        assert_eq!(setup.latest(ALL_USERS_RULE).await.1, "passed");
    }
    setup.directory.lock().unwrap().system_alert_refusal = None;

    // Cross-customer policy response mismatch -> insufficient_evidence.
    {
        let mut google = setup.directory.lock().unwrap();
        let mut foreign = system_alert_policy(
            "suspicious-login",
            "Suspicious login",
            "ACTIVE",
            "ENABLED",
            Some("HIGH"),
            Some(&["ciso@northwind.example"]),
        );
        foreign["customer"] = json!("customers/Cforeign");
        google.system_alert_policies[0] = foreign;
    }
    setup.run_scheduled().await;
    let (foreign_check, outcome, record) = setup.latest(SYSTEM_ALERTS_RULE).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["source_unavailable"]));
    assert_eq!(
        setup.replay(&foreign_check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    // Truncated nextPageToken pagination -> insufficient_evidence.
    {
        let mut google = setup.directory.lock().unwrap();
        google.system_alert_policies[0] = system_alert_policy(
            "suspicious-login",
            "Suspicious login",
            "ACTIVE",
            "ENABLED",
            Some("HIGH"),
            Some(&["ciso@northwind.example"]),
        );
        google.system_alert_truncate_next_page = true;
    }
    setup.run_scheduled().await;
    let (trunc_check, outcome, record) = setup.latest(SYSTEM_ALERTS_RULE).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["source_unavailable"]));
    assert_eq!(
        setup.replay(&trunc_check).await.outcome.as_str(),
        "insufficient_evidence"
    );
    setup
        .directory
        .lock()
        .unwrap()
        .system_alert_truncate_next_page = false;

    // Missing POLICY_SCOPE at consent -> insufficient_evidence naming POLICY_SCOPE.
    setup.directory.lock().unwrap().consent_scopes =
        vec![READ_SCOPE.to_owned(), ROLE_SCOPE.to_owned()];
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (scope_check, outcome, record) = setup.latest(SYSTEM_ALERTS_RULE).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
    assert!(gap_detail(&record).contains(POLICY_SCOPE), "{record}");
    assert_eq!(
        setup.replay(&scope_check).await.outcome.as_str(),
        "insufficient_evidence"
    );

    setup.assert_no_secret_leaked();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn system_alert_notifications_enforces_rbac_and_cross_workspace_isolation() {
    let setup = setup().await;
    let (status, _) = setup.client.consent(&setup.operator).await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, _, _) = setup.latest(SYSTEM_ALERTS_RULE).await;

    // Non-operator roles cannot change this test's settings (403 role_not_allowed).
    for (name, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&setup.pool, &setup.app, &setup.workspace, name, role).await;
        let (status, body) = setup
            .client
            .send(
                "PUT",
                &format!("/api/test-catalog/{SYSTEM_ALERTS_RULE}/settings/required_alert_rules"),
                &cookie,
                Some(json!({
                    "state": "operator",
                    "value": { "kind": "names", "names": ["Suspicious login"] }
                })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{name}: {body}");
    }

    // Cross-workspace operator gets 404 byte-identical to a missing check.
    let other_workspace = access::random_token().unwrap()[..32].to_owned();
    let other_operator = sign_in(
        &setup.pool,
        &setup.app,
        &other_workspace,
        "other-owner",
        Role::Operator,
    )
    .await;

    let mut export_responses = Vec::new();
    for target_check in [check_id.as_str(), "google-system-alert-notifications-0000"] {
        let response = setup
            .app
            .clone()
            .oneshot(
                Request::post(format!("/api/checks/{target_check}/connector-record"))
                    .header(header::COOKIE, &other_operator)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "workspaceId": other_workspace }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{target_check}");
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        export_responses.push(bytes);
    }
    assert_eq!(
        export_responses[0], export_responses[1],
        "cross-workspace connector-record refusal must be byte-identical to missing check"
    );

    let (status_other, body_other) = setup
        .client
        .send(
            "GET",
            &format!("/api/checks/{check_id}"),
            &other_operator,
            None,
        )
        .await;
    let (status_missing, body_missing) = setup
        .client
        .send(
            "GET",
            "/api/checks/google-system-alert-notifications-0000",
            &other_operator,
            None,
        )
        .await;
    assert_eq!(status_other, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_other, body_missing);
}
