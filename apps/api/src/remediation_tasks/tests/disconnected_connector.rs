use std::{num::NonZeroU64, process::Command, sync::Arc, time::Duration as StdDuration};

use axum::{Extension, body::to_bytes, http::Request};
use chrono::{Days, Utc};
use url::Url;

use super::*;
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, RuleIdentity,
        Target, store as contract,
    },
    github_routes::Connection,
    github_tests::rules::{BRANCH_PROTECTED, SECRET_SCANNING},
    github_transport::{AppCredentials, GitHubTransport},
    google_routes,
    slack_connector::{
        client::Slack,
        rules::{ADMINS_TWO_FACTOR, MEMBERS_TWO_FACTOR},
        tests::contract::{FakeSlack, token_file_config},
    },
};

struct DisconnectedFixture {
    pool: PgPool,
    app: Router,
    workspace: String,
}

fn rsa_pem() -> Vec<u8> {
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    key.stdout
}

async fn connected_fixture() -> DisconnectedFixture {
    connected_fixture_with_slack(None).await
}

async fn connected_fixture_with_slack(slack: Option<Slack>) -> DisconnectedFixture {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let credentials = AppCredentials::new(
        NonZeroU64::new(1).unwrap(),
        NonZeroU64::new(2).unwrap(),
        &rsa_pem(),
    )
    .unwrap();
    let transport = GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap();
    let connection = Arc::new(Connection::fixture_for(
        workspace.clone(),
        ("northwind", "api"),
        credentials,
        transport,
        None,
    ));
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(connection as Arc<dyn std::any::Any + Send + Sync>),
    };
    let mut app = crate::handoff_package::signed_app(state, Path::new("unused")).layer(Extension(
        google_routes::Config::fixture(workspace.clone(), "/run/secrets/google_client_secret"),
    ));
    if let Some(slack) = slack {
        app = app.layer(Extension(token_file_config(
            &workspace,
            "xoxp-1111-2222-3333-northwind",
            slack,
        )));
    }
    DisconnectedFixture {
        pool,
        app,
        workspace,
    }
}

fn slack_auth_test() -> (&'static str, u16, Value) {
    (
        "auth.test",
        200,
        json!({"ok": true, "team": "Northwind", "team_id": "T0NORTHWIND", "user_id": "U0PRIYA", "user": "priya"}),
    )
}

fn slack_auth_revoke() -> (&'static str, u16, Value) {
    ("auth.revoke", 200, json!({"ok": true, "revoked": true}))
}

impl DisconnectedFixture {
    async fn login(&self, workspace: &str, member: &str, role: Role) -> String {
        let code = crate::members::codes::issue_code(&self.pool, workspace, member, role, None)
            .await
            .unwrap();
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post("/api/session")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"code": code}).to_string()))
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

    async fn call_raw(
        &self,
        path: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Vec<u8>) {
        let mut builder = match &body {
            Some(_) => Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json"),
            None => Request::get(path),
        };
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let request = match body {
            Some(body) => builder.body(Body::from(body.to_string())).unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, bytes.to_vec())
    }

    async fn call(&self, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (status, bytes) = self.call_raw(path, Some(cookie), body).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn record_rule_run(
        &self,
        rule: RuleIdentity,
        target_id: &str,
        target_name: &str,
        finished: DateTime<Utc>,
        outcome: Outcome,
    ) -> String {
        let result = CheckResult::new(
            Collection {
                rule,
                target: Target {
                    id: target_id.to_owned(),
                    name: target_name.to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec![target_name.to_owned()],
                    window_from: None,
                    as_of: finished,
                    collector_version: "test-collector@1",
                    started_at: finished,
                    finished_at: finished,
                },
                coverage: Coverage::complete(),
            },
            outcome,
            vec![Observation {
                key: format!("{target_id}-{outcome:?}"),
                label: "Observed setting".to_owned(),
                detail: format!("Outcome: {}", outcome.as_str()),
                source: target_name.to_owned(),
                observed_at: finished,
            }],
            rule.statement.to_owned(),
        );
        let mut tx = self.pool.begin().await.unwrap();
        let id = contract::record(&mut tx, &self.workspace, &result)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn digest(&self, check: &str, cookie: &str) -> String {
        let (status, review) = self
            .call(&format!("/api/checks/{check}/review"), cookie, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{review}");
        review["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

fn find_my_work_item<'a>(work: &'a Value, kind: &str, id: &str) -> Option<&'a Value> {
    for group in ["overdue", "dueSoon", "upcoming", "waiting", "noDate"] {
        if let Some(items) = work["groups"][group]["items"].as_array()
            && let Some(item) = items
                .iter()
                .find(|item| item["kind"] == kind && item["id"] == id)
        {
            return Some(item);
        }
    }
    None
}

fn find_attention_row<'a>(attention: &'a Value, group: &str, id: &str) -> Option<&'a Value> {
    attention["groups"][group]["rows"]
        .as_array()?
        .iter()
        .find(|row| row["id"] == id)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnect_github_settle_one_reconnect_and_prove_other_end_to_end() {
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;
    let auditor = f.login(&w, "auditor", Role::Reviewer).await;
    let now = Utc::now();

    // Two failing GitHub connector checks on two different rules.
    let failed_1 = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            now - Duration::hours(4),
            Outcome::Failed,
        )
        .await;
    let failed_2 = f
        .record_rule_run(
            SECRET_SCANNING,
            "987",
            "northwind/api",
            now - Duration::hours(4),
            Outcome::Failed,
        )
        .await;

    let due = due_in(14);
    let (status, t1) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-1", &failed_1, "operator", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{t1}");
    let t1_id = t1["id"].as_str().unwrap().to_owned();

    let (status, t2) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-2", &failed_2, "operator", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{t2}");
    let t2_id = t2["id"].as_str().unwrap().to_owned();

    // Make T1 overdue so Needs attention covers BOTH overdueRemediations and disconnectedRemediations.
    sqlx::query(
        "UPDATE remediation_tasks SET due_on = due_on - 30 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(t1_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    // While connected: neither task is marked disconnected, and closing without proof is refused.
    assert_eq!(t1["connectorDisconnected"], false);
    assert_eq!(t1["connectorDisconnectedAt"], Value::Null);
    let (_, work_before) = f.call("/api/my-work", &operator, None).await;
    let work_t1 = find_my_work_item(&work_before, "remediation_task", &t1_id).unwrap();
    assert!(work_t1.get("connectorDisconnected").is_none(), "{work_t1}");
    let (_, attn_before) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(
        attn_before["groups"]["disconnectedRemediations"]["total"],
        0
    );

    let close_t1_path = format!("/api/remediations/{t1_id}/close");
    let (status, connected_refusal) = f
        .call(
            &close_t1_path,
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Trying while connected."})),
        )
        .await;
    assert_eq!(
        (status, connected_refusal["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );

    // Acceptance 1: Disconnect GitHub -> both tasks show connectorDisconnected + disconnect date
    // on the task, in My work, and in Needs attention.
    let (status, disc) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{disc}");
    let disconnected_at = disc["connector"]["disconnected"]["at"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, listed) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    for tid in [&t1_id, &t2_id] {
        let task = listed["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == tid.as_str())
            .unwrap();
        assert_eq!(task["connectorDisconnected"], true, "{task}");
        assert_eq!(
            task["connectorDisconnectedAt"],
            disconnected_at.as_str(),
            "{task}"
        );
        let (st, single) = f
            .call(&format!("/api/remediations/{tid}"), &operator, None)
            .await;
        assert_eq!(st, StatusCode::OK, "{single}");
        assert_eq!(single["connectorDisconnected"], true);
        assert_eq!(single["connectorDisconnectedAt"], disconnected_at.as_str());
    }

    let (status, work_disc) = f.call("/api/my-work", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{work_disc}");
    for tid in [&t1_id, &t2_id] {
        let item = find_my_work_item(&work_disc, "remediation_task", tid).unwrap();
        assert_eq!(item["connectorDisconnected"], true, "{item}");
        assert_eq!(
            item["connectorDisconnectedAt"],
            disconnected_at.as_str(),
            "{item}"
        );
    }

    let (status, attn_disc) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{attn_disc}");
    assert_eq!(
        attn_disc["groups"]["disconnectedRemediations"]["total"], 2,
        "{attn_disc}"
    );
    for tid in [&t1_id, &t2_id] {
        let row = find_attention_row(&attn_disc, "disconnectedRemediations", tid).unwrap();
        assert_eq!(row["connectorDisconnected"], true, "{row}");
        assert_eq!(
            row["connectorDisconnectedAt"],
            disconnected_at.as_str(),
            "{row}"
        );
        assert_eq!(
            DateTime::parse_from_rfc3339(row["since"].as_str().unwrap())
                .unwrap()
                .with_timezone(&Utc),
            DateTime::parse_from_rfc3339(&disconnected_at)
                .unwrap()
                .with_timezone(&Utc),
            "{row}"
        );
    }
    let overdue_t1 = find_attention_row(&attn_disc, "overdueRemediations", &t1_id).unwrap();
    assert_eq!(overdue_t1["connectorDisconnected"], true, "{overdue_t1}");
    assert_eq!(
        overdue_t1["connectorDisconnectedAt"],
        disconnected_at.as_str()
    );

    // Acceptance 2: Closing without a reason is refused; with a reason it closes without proof
    // and history names the reason and the operator.
    for blank in ["", "   \n\t  "] {
        let (status, body) = f
            .call(
                &close_t1_path,
                &operator,
                Some(json!({"workspaceId": w, "memberId": "operator", "note": blank})),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_request"))
        );
    }

    let reason = "Repository retired after disconnecting GitHub.";
    let (status, closed_t1) = f
        .call(
            &close_t1_path,
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": reason})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed_t1}");
    assert_eq!(closed_t1["status"], "closed_without_proof");
    assert_eq!(closed_t1["closedBy"], "without_proof");
    assert_eq!(closed_t1["closureNote"], reason);
    assert_eq!(
        closed_t1["closedConnectorDisconnectedAt"],
        disconnected_at.as_str()
    );
    assert_eq!(closed_t1["verifiedBy"]["id"], "operator");
    assert!(closed_t1["verifiedAt"].is_string());
    assert_eq!(closed_t1["overdue"], false);
    assert_eq!(closed_t1["proofCheckId"], Value::Null);
    let history = closed_t1["history"].as_array().unwrap();
    let entry = history.last().unwrap();
    assert_eq!(entry["kind"], "closed_without_proof");
    assert_eq!(entry["actor"]["id"], "operator");
    assert_eq!(entry["note"], reason);

    // Idempotent replay with same reason succeeds; different reason is refused.
    let (status, replay) = f
        .call(
            &close_t1_path,
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": reason})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    let (status, diff) = f
        .call(
            &close_t1_path,
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Another reason."})),
        )
        .await;
    assert_eq!(
        (status, diff["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_conflict"))
    );

    // Activity records the closure without proof.
    let (status, activity) = f.call("/api/workspace/activity", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    assert!(
        activity["events"].as_array().unwrap().iter().any(|ev| {
            ev["kind"] == "remediation_closed_without_proof"
                && ev["checkId"] == failed_1.as_str()
                && ev["memberId"] == "operator"
        }),
        "{activity}"
    );

    // Closed task leaves My work (both remediation_task and failed_check) and Needs attention.
    let (_, work_after_close) = f.call("/api/my-work", &operator, None).await;
    assert!(find_my_work_item(&work_after_close, "remediation_task", &t1_id).is_none());
    assert!(find_my_work_item(&work_after_close, "failed_check", &failed_1).is_none());
    assert!(find_my_work_item(&work_after_close, "remediation_task", &t2_id).is_some());
    let (_, attn_after_close) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(
        attn_after_close["groups"]["disconnectedRemediations"]["total"],
        1
    );
    assert_eq!(
        attn_after_close["groups"]["overdueRemediations"]["total"],
        0
    );

    // Acceptance 3: Auditor reading a selected check sees original failure, dates, closure
    // without proof, operator (without active status), and reason — in both API read & handoff export.
    let digest_1 = f.digest(&failed_1, &operator).await;
    let today = Utc::now().date_naive();
    let from = today.checked_sub_days(Days::new(7)).unwrap().to_string();
    let until = today.checked_add_days(Days::new(7)).unwrap().to_string();
    let (status, eng) = f
        .call(
            "/api/audit-engagements",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "eng-1",
                "title": "FY2026 Audit",
                "reviewerMemberId": "auditor",
                "periodFrom": from,
                "periodUntil": until,
                "accessStartsOn": from,
                "accessEndsOn": until,
                "selections": [{"kind": "check", "checkId": failed_1, "evidenceRevisionDigest": digest_1}]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (status, rel) = f
        .call(
            &format!("/api/audit-engagements/{eng_id}/release"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rel}");

    let check_path =
        format!("/api/audit-engagements/{eng_id}/checks/{failed_1}/revisions/{digest_1}");
    let (status, audit_view) = f.call(&check_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{audit_view}");
    assert_eq!(audit_view["evidence"]["status"], "failed");
    assert!(audit_view["evidence"]["checkedAt"].is_string());
    let closures = audit_view["remediationClosuresWithoutProof"]
        .as_array()
        .unwrap();
    assert_eq!(closures.len(), 1, "{audit_view}");
    assert_eq!(closures[0]["taskId"], t1_id.as_str());
    assert_eq!(closures[0]["failureCheckId"], failed_1.as_str());
    assert!(closures[0]["failedAt"].is_string());
    assert!(closures[0]["openedAt"].is_string());
    assert!(closures[0]["closedAt"].is_string());
    assert_eq!(
        closures[0]["connectorDisconnectedAt"],
        disconnected_at.as_str()
    );
    assert_eq!(closures[0]["closedBy"]["id"], "operator");
    assert!(
        closures[0]["closedBy"].get("active").is_none(),
        "{audit_view}"
    );
    assert_eq!(closures[0]["reason"], reason);

    // Operator reading the same selected check sees active status on closedBy.
    let (status, op_audit_view) = f.call(&check_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{op_audit_view}");
    assert_eq!(
        op_audit_view["remediationClosuresWithoutProof"][0]["closedBy"]["active"],
        true
    );

    // Signed audit handoff also carries the closure without proof (without active status).
    let (status, zip_bytes) = f
        .call_raw(
            &format!("/api/audit-engagements/{eng_id}/export"),
            Some(&auditor),
            Some(json!({"workspaceId": w, "memberId": "auditor"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let handoff = crate::handoff_package::test_support::unpack(&zip_bytes);
    let exported_check = handoff["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["checkId"] == failed_1.as_str())
        .unwrap();
    let exported_closure = &exported_check["remediationClosuresWithoutProof"][0];
    assert_eq!(exported_closure["taskId"], t1_id.as_str());
    assert_eq!(exported_closure["reason"], reason);
    assert_eq!(exported_closure["closedBy"]["id"], "operator");
    assert!(exported_closure["closedBy"].get("active").is_none());

    // Acceptance 4: Reconnect GitHub -> T2 returns to proof-based closing; next passing run closes T2.
    let (status, reconn) = f
        .call(
            "/api/connectors/inventory/github/reconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reconn}");

    let (status, t2_after_reconn) = f
        .call(&format!("/api/remediations/{t2_id}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{t2_after_reconn}");
    assert_eq!(t2_after_reconn["status"], "open");
    assert_eq!(t2_after_reconn["connectorDisconnected"], false);
    assert_eq!(t2_after_reconn["connectorDisconnectedAt"], Value::Null);

    let (_, work_reconn) = f.call("/api/my-work", &operator, None).await;
    let work_t2 = find_my_work_item(&work_reconn, "remediation_task", &t2_id).unwrap();
    assert!(work_t2.get("connectorDisconnected").is_none(), "{work_t2}");
    let (_, attn_reconn) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(
        attn_reconn["groups"]["disconnectedRemediations"]["total"],
        0
    );

    // Closing T2 without proof after reconnect is refused again.
    let (status, refused_t2) = f
        .call(
            &format!("/api/remediations/{t2_id}/close"),
            &operator,
            Some(
                json!({"workspaceId": w, "memberId": "operator", "note": "Too late, reconnected."}),
            ),
        )
        .await;
    assert_eq!(
        (status, refused_t2["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );

    // Passing run of T2's rule closes T2 by proof!
    let passed_2 = f
        .record_rule_run(
            SECRET_SCANNING,
            "987",
            "northwind/api",
            now - Duration::hours(1),
            Outcome::Passed,
        )
        .await;
    let (status, t2_closed) = f
        .call(&format!("/api/remediations/{t2_id}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{t2_closed}");
    assert_eq!(t2_closed["status"], "verified");
    assert_eq!(t2_closed["closedBy"], "run");
    assert_eq!(t2_closed["proofCheckId"], passed_2.as_str());

    // A later passing run of T1's rule NEVER overwrites T1's closed_without_proof history.
    f.record_rule_run(
        BRANCH_PROTECTED,
        "987",
        "northwind/api",
        now - Duration::hours(1),
        Outcome::Passed,
    )
    .await;
    let (status, t1_still_without_proof) = f
        .call(&format!("/api/remediations/{t1_id}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{t1_still_without_proof}");
    assert_eq!(t1_still_without_proof["status"], "closed_without_proof");
    assert_eq!(t1_still_without_proof["closedBy"], "without_proof");
    assert_eq!(t1_still_without_proof["proofCheckId"], Value::Null);
    assert_eq!(
        t1_still_without_proof["closedConnectorDisconnectedAt"],
        disconnected_at.as_str()
    );

    // A NEW failing run of T1's rule AFTER closure surfaces again in My work as failed_check.
    let new_failure = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            Utc::now() + Duration::seconds(5),
            Outcome::Failed,
        )
        .await;
    let (_, work_new_fail) = f.call("/api/my-work", &operator, None).await;
    assert!(
        find_my_work_item(&work_new_fail, "failed_check", &new_failure).is_some(),
        "{work_new_fail}"
    );

    // Disconnecting GitHub again and trying to close already-proven T2 without proof is refused.
    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, proven_refusal) = f
        .call(
            &format!("/api/remediations/{t2_id}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Already closed by proof."})),
        )
        .await;
    assert_eq!(
        (status, proven_refusal["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_conflict"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnected_connector_close_refuses_unauthorized_roles_and_cross_workspace() {
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let other_workspace = access::random_token().unwrap();
    let operator = f.login(&w, "operator", Role::Operator).await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer).await;
    let participant = f.login(&w, "participant", Role::Participant).await;
    let tester = f.login(&w, "tester", Role::Tester).await;
    let contributor = f.login(&w, "contributor", Role::Operator).await;
    let admin_only = f.login(&w, "admin-only", Role::Operator).await;
    let foreign = f
        .login(&other_workspace, "foreign-op", Role::Operator)
        .await;

    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'contributor'",
    )
    .bind(&w)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['administrator']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'admin-only'",
    )
    .bind(&w)
    .execute(&f.pool)
    .await
    .unwrap();

    let failed = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            Utc::now() - Duration::hours(2),
            Outcome::Failed,
        )
        .await;
    let (_, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open", &failed, "operator", &due_in(7))),
        )
        .await;
    let tid = task["id"].as_str().unwrap().to_owned();

    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let close_path = format!("/api/remediations/{tid}/close");

    // Unauthenticated -> 401.
    let (status, _) = f
        .call_raw(
            &close_path,
            None,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "No session."})),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Reviewer, participant, tester, contributor-only, and administrator-only -> 403 role_not_allowed.
    for (cookie, member) in [
        (&reviewer, "reviewer"),
        (&participant, "participant"),
        (&tester, "tester"),
        (&contributor, "contributor"),
        (&admin_only, "admin-only"),
    ] {
        let (status, body) = f
            .call(
                &close_path,
                cookie,
                Some(json!({"workspaceId": w, "memberId": member, "note": "Should be refused."})),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("role_not_allowed")),
            "{member}"
        );
    }

    // Another workspace gets 404 byte-identical to a missing task ID.
    let (foreign_status, foreign_bytes) = f
        .call_raw(
            &close_path,
            Some(&foreign),
            Some(json!({"workspaceId": other_workspace, "memberId": "foreign-op", "note": "Cross workspace."})),
        )
        .await;
    let (missing_status, missing_bytes) = f
        .call_raw(
            "/api/remediations/999999999/close",
            Some(&foreign),
            Some(json!({"workspaceId": other_workspace, "memberId": "foreign-op", "note": "Missing task."})),
        )
        .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);

    // Task stayed open.
    let (_, still_open) = f
        .call(&format!("/api/remediations/{tid}"), &operator, None)
        .await;
    assert_eq!(still_open["status"], "open");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnected_connector_and_closure_without_proof_leave_exception_expiry_untouched() {
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;
    let approver = f.login(&w, "approver", Role::Operator).await;
    let failed = record_google_run(
        &f.pool,
        &w,
        "C03northwind",
        Utc::now() - Duration::hours(2),
        &[false],
        None,
    )
    .await;

    // Propose and approve an exception expiring in 30 days.
    let digest = f.digest(&failed, &operator).await;
    let exc_route = format!("/api/checks/{failed}/exceptions");
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, proposed) = f
        .call(
            &exc_route,
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "exc-1",
                "evidenceRevisionDigest": digest,
                "ownerMemberId": "operator",
                "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
                "reason": "Temporary exception.",
                "expiresAt": expires
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exc_id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, decided) = f
        .call(
            &format!("{exc_route}/{exc_id}/decision"),
            &approver,
            Some(json!({
                "workspaceId": w,
                "memberId": "approver",
                "requestId": "dec-1",
                "evidenceRevisionDigest": digest,
                "decision": "approved",
                "reason": "Approved for 30 days."
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let original_expiry = decided["exception"]["expiresAt"]
        .as_str()
        .unwrap()
        .to_owned();

    // Open a remediation task on the same failed check.
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-g", &failed, "operator", &due_in(14))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let tid = task["id"].as_str().unwrap().to_owned();

    // Disconnect Google Workspace and close the task without proof.
    let (status, _) = f
        .call(
            "/api/connectors/inventory/google_workspace/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, exc_after_disc) = f
        .call(
            &format!("{exc_route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exc_after_disc["exception"]["state"], "approved");
    assert_eq!(
        exc_after_disc["exception"]["expiresAt"],
        original_expiry.as_str()
    );

    let (status, closed) = f
        .call(
            &format!("/api/remediations/{tid}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Google Workspace disconnected."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "closed_without_proof");

    // Exception is still approved with the exact same expiry.
    let (status, exc_after_close) = f
        .call(
            &format!("{exc_route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exc_after_close["exception"]["state"], "approved");
    assert_eq!(
        exc_after_close["exception"]["expiresAt"],
        original_expiry.as_str()
    );

    // Once its own expiry passes, the exception expires on schedule.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '31 days',
             expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(exc_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    let (_, exc_expired) = f
        .call(
            &format!("{exc_route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(exc_expired["exception"]["state"], "expired");
    let (_, attn) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attn["groups"]["expiredExceptions"]["total"], 1);
    assert_eq!(
        attn["groups"]["expiredExceptions"]["rows"][0]["id"],
        exc_id.as_str()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_and_legacy_github_scheduled_tasks_support_disconnect_and_close_without_proof() {
    let fake_slack = FakeSlack::start(vec![
        slack_auth_test(),
        slack_auth_revoke(),
        slack_auth_test(),
    ])
    .await;
    let f = connected_fixture_with_slack(Some(fake_slack.slack)).await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;

    // 1. Slack connector tasks through real Slack connect, disconnect, and reconnect routes.
    let (status, started) = f
        .call(
            "/api/connectors/slack/start",
            &operator,
            Some(json!({"intervalHours": 24})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{started}");

    let slack_failed_1 = f
        .record_rule_run(
            ADMINS_TWO_FACTOR,
            "T0NORTHWIND",
            "Northwind Slack",
            Utc::now() - Duration::hours(2),
            Outcome::Failed,
        )
        .await;
    let slack_failed_2 = f
        .record_rule_run(
            MEMBERS_TWO_FACTOR,
            "T0NORTHWIND",
            "Northwind Slack",
            Utc::now() - Duration::hours(2),
            Outcome::Failed,
        )
        .await;
    let (status, slack_task_1) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "open-slack-1",
                &slack_failed_1,
                "operator",
                &due_in(7),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_task_1}");
    let slack_tid_1 = slack_task_1["id"].as_str().unwrap().to_owned();

    let (status, slack_task_2) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "open-slack-2",
                &slack_failed_2,
                "operator",
                &due_in(7),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_task_2}");
    let slack_tid_2 = slack_task_2["id"].as_str().unwrap().to_owned();

    // While Slack is connected, closing without proof is refused.
    let (status, body) = f
        .call(
            &format!("/api/remediations/{slack_tid_1}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Before disconnect."})),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );

    // Disconnect Slack end-to-end via POST /api/connectors/slack/disconnect.
    let (status, disconnected) = f
        .call(
            "/api/connectors/slack/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert!(disconnected["connection"].is_null(), "{disconnected}");

    for tid in [&slack_tid_1, &slack_tid_2] {
        let (status, read) = f
            .call(&format!("/api/remediations/{tid}"), &operator, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["connectorDisconnected"], true);
        assert!(read["connectorDisconnectedAt"].is_string());
    }

    // Close task 1 without proof while Slack is disconnected.
    let (status, slack_closed) = f
        .call(
            &format!("/api/remediations/{slack_tid_1}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Slack disconnected."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_closed}");
    assert_eq!(slack_closed["status"], "closed_without_proof");
    assert_eq!(slack_closed["closedBy"], "without_proof");

    // Reconnect Slack end-to-end via POST /api/connectors/slack/start.
    let (status, reconnected) = f
        .call(
            "/api/connectors/slack/start",
            &operator,
            Some(json!({"intervalHours": 24})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");

    // Task 2 returns to connected state and refuses close without proof; task 1 stays closed.
    let (status, slack_t2_reconn) = f
        .call(&format!("/api/remediations/{slack_tid_2}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_t2_reconn}");
    assert_eq!(slack_t2_reconn["status"], "open");
    assert_eq!(slack_t2_reconn["connectorDisconnected"], false);
    assert_eq!(slack_t2_reconn["connectorDisconnectedAt"], Value::Null);

    let (status, refused_after_reconn) = f
        .call(
            &format!("/api/remediations/{slack_tid_2}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "After reconnect."})),
        )
        .await;
    assert_eq!(
        (status, refused_after_reconn["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );

    let (status, slack_t1_reconn) = f
        .call(&format!("/api/remediations/{slack_tid_1}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_t1_reconn}");
    assert_eq!(slack_t1_reconn["status"], "closed_without_proof");

    // 2. Legacy github_scheduled_check tasks: closing one without proof removes it from legacy
    // GET /api/remediations/github (so callers do not show it as open or offer Verify with passing
    // run) while keeping still-open legacy tasks visible and preserving unified /api/remediations.
    let (legacy_tid, legacy_check_id, legacy_open_tid): (i64, String, i64) = sqlx::query_as(
        "WITH schedule AS (
             INSERT INTO github_check_schedules (workspace_id, installation_id, repository_id, start_at,
                                                 interval_hours, enabled, next_due_at)
             VALUES ($1, 7, 61, statement_timestamp() - interval '2 days', 24, true, statement_timestamp())
             RETURNING workspace_id),
         c1 AS (
             INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, 'github-approval-' || md5($1) || md5($1 || 'legacy1'), 'Change approval', 'Fixture',
                    'northwind/api', statement_timestamp() - interval '1 day', 'failed', 'rule'
             FROM schedule RETURNING id),
         c2 AS (
             INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, 'github-approval-' || md5($1) || md5($1 || 'legacy2'), 'Change approval 2', 'Fixture',
                    'northwind/api', statement_timestamp() - interval '12 hours', 'failed', 'rule'
             FROM schedule RETURNING id),
         run1 AS (
             INSERT INTO github_scheduled_check_runs (workspace_id, id, installation_id, repository_id, due_at,
                                                      window_from, rule_version, outcome, complete)
             SELECT $1, 1, 7, 61, statement_timestamp() - interval '1 day',
                    statement_timestamp() - interval '2 days', 'v1', 'failed', true
             FROM schedule RETURNING id),
         run2 AS (
             INSERT INTO github_scheduled_check_runs (workspace_id, id, installation_id, repository_id, due_at,
                                                      window_from, rule_version, outcome, complete)
             SELECT $1, 2, 7, 61, statement_timestamp() - interval '12 hours',
                    statement_timestamp() - interval '1 day', 'v1', 'failed', true
             FROM schedule RETURNING id),
         link1 AS (
             INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             SELECT $1, run1.id, c1.id FROM run1, c1 RETURNING run_id, check_id),
         link2 AS (
             INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             SELECT $1, run2.id, c2.id FROM run2, c2 RETURNING run_id, check_id),
         t1 AS (
             INSERT INTO github_remediations (workspace_id, failure_run_id, failure_check_id, owner_member_id,
                                              opened_by, assigned_by)
             SELECT $1, run_id, check_id, 'operator', 'operator', 'operator' FROM link1 RETURNING id, failure_check_id),
         t2 AS (
             INSERT INTO github_remediations (workspace_id, failure_run_id, failure_check_id, owner_member_id,
                                              opened_by, assigned_by)
             SELECT $1, run_id, check_id, 'operator', 'operator', 'operator' FROM link2 RETURNING id)
         SELECT t1.id, t1.failure_check_id, t2.id FROM t1, t2",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    for tid in [legacy_tid, legacy_open_tid] {
        sqlx::query(
            "INSERT INTO github_remediation_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
             VALUES ($1, $2, 'assigned', 'operator', 'operator')",
        )
        .bind(&w)
        .bind(tid)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    // Before closing without proof, both open legacy tasks appear on GET /api/remediations/github.
    let (status, legacy_before) = f.call("/api/remediations/github", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{legacy_before}");
    assert!(
        legacy_before["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == legacy_tid.to_string().as_str()),
        "{legacy_before}"
    );

    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, legacy_read) = f
        .call(&format!("/api/remediations/{legacy_tid}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{legacy_read}");
    assert_eq!(legacy_read["connectorDisconnected"], true);

    let (status, legacy_closed) = f
        .call(
            &format!("/api/remediations/{legacy_tid}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Legacy GitHub check closed after disconnect."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{legacy_closed}");
    assert_eq!(legacy_closed["status"], "closed_without_proof");
    assert_eq!(legacy_closed["closedBy"], "without_proof");

    // Legacy /api/remediations/github excludes the closed-without-proof task so callers do not
    // render it as open with "Verify with passing run", while still listing open legacy tasks.
    let (status, legacy_page) = f.call("/api/remediations/github", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{legacy_page}");
    let legacy_tasks = legacy_page["tasks"].as_array().unwrap();
    assert!(
        !legacy_tasks
            .iter()
            .any(|item| item["id"] == legacy_tid.to_string().as_str()),
        "closed-without-proof legacy task must not appear as open: {legacy_page}"
    );
    assert!(
        legacy_tasks
            .iter()
            .any(|item| item["id"] == legacy_open_tid.to_string().as_str()),
        "open legacy task should remain listed: {legacy_page}"
    );

    // Unified /api/remediations/{id} still exposes the closed-without-proof task.
    let (status, unified_legacy) = f
        .call(&format!("/api/remediations/{legacy_tid}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{unified_legacy}");
    assert_eq!(unified_legacy["status"], "closed_without_proof");

    // Both legacy verify and legacy re-assign refuse the closed-without-proof task with Conflict.
    let (status, _) = f
        .call(
            &format!("/api/remediations/github/{legacy_tid}/verify"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "proofRunId": "2",
                "proofCheckId": format!("github-approval-{}", "b".repeat(64))
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, reassign_body) = f
        .call(
            "/api/remediations/github",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "legacy-reassign-after-close",
                "failureRunId": "1",
                "failureCheckId": legacy_check_id,
                "ownerMemberId": "operator"
            })),
        )
        .await;
    assert_eq!(
        (status, reassign_body["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_conflict"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn closed_without_proof_bounds_post_reconnect_failures_and_refuses_duplicate_task() {
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;
    let auditor = f.login(&w, "auditor", Role::Reviewer).await;

    // c1 fails 45 days ago (past the 30-day high-severity default SLA).
    let c1_time = Utc::now() - Duration::days(45);
    let c1 = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            c1_time,
            Outcome::Failed,
        )
        .await;

    let (status, t1) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-c1", &c1, "operator", &due_in(14))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{t1}");
    let t1_id = t1["id"].as_str().unwrap().to_owned();

    // Disconnect GitHub and settle T1 without proof.
    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let reason_1 = "First disconnect settlement.";
    let (status, closed_t1) = f
        .call(
            &format!("/api/remediations/{t1_id}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": reason_1})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed_t1}");
    assert_eq!(closed_t1["status"], "closed_without_proof");

    // Settled check c1 is no longer eligible for a new task (both due-dates and POST refuse with
    // 409 remediation_not_eligible), while replaying T1's original requestId still returns T1.
    let (status, due_refused) = f
        .call(
            &format!("/api/remediations/due-dates?sourceKind=connector_check&sourceId={c1}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(
        (status, due_refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
    let (status, dup_refused) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "dup-c1", &c1, "operator", &due_in(14))),
        )
        .await;
    assert_eq!(
        (status, dup_refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
    let (status, replay_t1) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-c1", &c1, "operator", &due_in(14))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replay_t1}");
    assert_eq!(replay_t1["id"], t1_id.as_str());

    // Reconnect GitHub without any passing run, backdate T1's closure to 33 days ago (simulating
    // Day 1 -> Day 12 close -> Day 45 reconnect), then record two post-reconnect failures c2 and c3.
    sqlx::query(
        "UPDATE remediation_tasks
         SET verified_at = statement_timestamp() - interval '33 days',
             closed_connector_disconnected_at = statement_timestamp() - interval '33 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(t1_id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/reconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let c2_time = Utc::now() - Duration::hours(2);
    let c2 = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            c2_time,
            Outcome::Failed,
        )
        .await;
    let c3 = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            c2_time + Duration::hours(1),
            Outcome::Failed,
        )
        .await;

    // Due-date defaults for c2 and c3 must count from c2 (NOT from settled 45-day-old c1).
    let expected_discovered = c2_time.date_naive();
    let expected_high_due = expected_discovered.checked_add_days(Days::new(30)).unwrap();
    for check_id in [&c2, &c3] {
        let (status, defaults) = f
            .call(
                &format!(
                    "/api/remediations/due-dates?sourceKind=connector_check&sourceId={check_id}"
                ),
                &operator,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{defaults}");
        assert_eq!(
            defaults["discoveredOn"],
            expected_discovered.to_string(),
            "{defaults}"
        );
        let high_due = defaults["defaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["severity"] == "high")
            .unwrap()["dueOn"]
            .as_str()
            .unwrap();
        assert_eq!(high_due, expected_high_due.to_string(), "{defaults}");
    }

    // Opening a task for c3 with the default high due date succeeds (does not fail with 400
    // invalid_due_date from c1's old date) and records first_failure_check_id = c2.
    let (status, t2) = f
        .call(
            "/api/remediations",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "open-c3-default-due",
                "sourceKind": "connector_check",
                "sourceId": c3,
                "ownerMemberId": "operator",
                "severity": "high"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{t2}");
    let t2_id = t2["id"].as_str().unwrap().to_owned();
    assert_eq!(t2["defaultDueOn"], expected_high_due.to_string());
    assert_eq!(t2["dueOn"], expected_high_due.to_string());
    let first_failure_db: Option<String> = sqlx::query_scalar(
        "SELECT first_failure_check_id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(t2_id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(first_failure_db.as_deref(), Some(c2.as_str()));

    // Disconnect again and close T2 without proof; auditor views and handoff must attach ONLY T1
    // to c1 and ONLY T2 to c2 (never leaking T2's closure onto earlier settled c1).
    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let reason_2 = "Second disconnect settlement.";
    let (status, closed_t2) = f
        .call(
            &format!("/api/remediations/{t2_id}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": reason_2})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed_t2}");

    let digest_1 = f.digest(&c1, &operator).await;
    let digest_2 = f.digest(&c2, &operator).await;
    let today = Utc::now().date_naive();
    let from = today.checked_sub_days(Days::new(60)).unwrap().to_string();
    let until = today.checked_add_days(Days::new(7)).unwrap().to_string();
    let (status, eng) = f
        .call(
            "/api/audit-engagements",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "eng-bounded-closures",
                "title": "Bounded Closure Audit",
                "reviewerMemberId": "auditor",
                "periodFrom": from,
                "periodUntil": until,
                "accessStartsOn": from,
                "accessEndsOn": until,
                "selections": [
                    {"kind": "check", "checkId": c1, "evidenceRevisionDigest": digest_1},
                    {"kind": "check", "checkId": c2, "evidenceRevisionDigest": digest_2}
                ]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (status, _) = f
        .call(
            &format!("/api/audit-engagements/{eng_id}/release"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, audit_c1) = f
        .call(
            &format!("/api/audit-engagements/{eng_id}/checks/{c1}/revisions/{digest_1}"),
            &auditor,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{audit_c1}");
    let c1_closures = audit_c1["remediationClosuresWithoutProof"]
        .as_array()
        .unwrap();
    assert_eq!(c1_closures.len(), 1, "{audit_c1}");
    assert_eq!(c1_closures[0]["taskId"], t1_id.as_str());
    assert_eq!(c1_closures[0]["reason"], reason_1);

    let (status, audit_c2) = f
        .call(
            &format!("/api/audit-engagements/{eng_id}/checks/{c2}/revisions/{digest_2}"),
            &auditor,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{audit_c2}");
    let c2_closures = audit_c2["remediationClosuresWithoutProof"]
        .as_array()
        .unwrap();
    assert_eq!(c2_closures.len(), 1, "{audit_c2}");
    assert_eq!(c2_closures[0]["taskId"], t2_id.as_str());
    assert_eq!(c2_closures[0]["reason"], reason_2);

    let (status, zip_bytes) = f
        .call_raw(
            &format!("/api/audit-engagements/{eng_id}/export"),
            Some(&auditor),
            Some(json!({"workspaceId": w, "memberId": "auditor"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let handoff = crate::handoff_package::test_support::unpack(&zip_bytes);
    for (check_id, expected_tid) in [(&c1, &t1_id), (&c2, &t2_id)] {
        let exported = handoff["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["checkId"] == check_id.as_str())
            .unwrap();
        let closures = exported["remediationClosuresWithoutProof"]
            .as_array()
            .unwrap();
        assert_eq!(closures.len(), 1, "{exported}");
        assert_eq!(closures[0]["taskId"], expected_tid.as_str());
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_close_without_proof_serializes_against_concurrent_reconnect() {
    let fake_slack = FakeSlack::start(vec![
        slack_auth_test(),
        slack_auth_revoke(),
        slack_auth_test(),
    ])
    .await;
    let f = connected_fixture_with_slack(Some(fake_slack.slack)).await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;

    // Connect Slack via the real route, open a Slack remediation task, then disconnect via the real route.
    let (status, _) = f
        .call(
            "/api/connectors/slack/start",
            &operator,
            Some(json!({"intervalHours": 24})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let slack_failed = f
        .record_rule_run(
            ADMINS_TWO_FACTOR,
            "T0NORTHWIND",
            "Northwind Slack",
            Utc::now() - Duration::hours(1),
            Outcome::Failed,
        )
        .await;
    let (status, slack_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "open-slack-race",
                &slack_failed,
                "operator",
                &due_in(7),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_task}");
    let tid = slack_task["id"].as_str().unwrap().to_owned();

    let (status, _) = f
        .call(
            "/api/connectors/slack/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Direction A: an in-flight Slack reconnect holds `workspaces FOR NO KEY UPDATE` while
    // inserting into `slack_connections` (uncommitted, so MVCC still shows zero `slack_connections`
    // rows). `POST /api/remediations/{id}/close` must block on the workspace row until the
    // reconnect commits, then see Slack connected and refuse with 409 connector_connected.
    let mut tx_reconnect = f.pool.begin().await.unwrap();
    let reconnect_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_reconnect)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&w)
        .execute(&mut *tx_reconnect)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, read_team_id, team_name, plan, sealed_token, granted_scopes,
              interval_hours, enterprise_install, sso_enforces_mfa, next_due_at, connected_by_member_id)
         VALUES ($1, 'T0NORTHWIND', 'T0NORTHWIND', 'Northwind', 'not_enterprise', decode('00', 'hex'),
                 ARRAY['users:read'], 24, false, false, statement_timestamp(), 'operator')",
    )
    .bind(&w)
    .execute(&mut *tx_reconnect)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state)
         VALUES ($1, 'slack', 'configured')",
    )
    .bind(&w)
    .execute(&mut *tx_reconnect)
    .await
    .unwrap();

    let close_task = tokio::spawn({
        let app = f.app.clone();
        let path = format!("/api/remediations/{tid}/close");
        let cookie = operator.clone();
        let body =
            json!({"workspaceId": w, "memberId": "operator", "note": "Race during reconnect."});
        async move {
            let response = app
                .oneshot(
                    Request::post(path)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie)
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    });

    tokio::time::timeout(StdDuration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock'
                   AND query LIKE '%workspaces%'
                   AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(reconnect_pid)
            .fetch_one(&f.pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing a disconnected Slack task must wait on an in-flight Slack reconnect");

    tx_reconnect.commit().await.unwrap();
    let (status, close_body) = tokio::time::timeout(StdDuration::from_secs(5), close_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (status, close_body["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );

    // Direction B: disconnect again, hold `workspaces FOR SHARE` (the close-without-proof lock),
    // and verify the real `POST /api/connectors/slack/start` reconnect blocks until released.
    let (status, _) = f
        .call(
            "/api/connectors/slack/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let mut tx_close = f.pool.begin().await.unwrap();
    let close_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_close)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR SHARE")
        .bind(&w)
        .execute(&mut *tx_close)
        .await
        .unwrap();

    let reconnect_task = tokio::spawn({
        let app = f.app.clone();
        let cookie = operator.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post("/api/connectors/slack/start")
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie)
                        .body(Body::from(json!({"intervalHours": 24}).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            response.status()
        }
    });

    tokio::time::timeout(StdDuration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock'
                   AND query LIKE '%workspaces%'
                   AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(close_pid)
            .fetch_one(&f.pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
    })
    .await
    .expect("Slack reconnect must wait on an in-flight close-without-proof workspace lock");

    tx_close.commit().await.unwrap();
    let reconnect_status = tokio::time::timeout(StdDuration::from_secs(5), reconnect_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reconnect_status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn my_work_suppresses_settled_failed_check_under_app_db_clock_skew() {
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;

    // Simulate API clock 30 seconds ahead of PostgreSQL `statement_timestamp()`.
    let skewed_check = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            Utc::now() + Duration::seconds(30),
            Outcome::Failed,
        )
        .await;
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "open-skewed",
                &skewed_check,
                "operator",
                &due_in(14),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let tid = task["id"].as_str().unwrap().to_owned();

    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/disconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, closed) = f
        .call(
            &format!("/api/remediations/{tid}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Closed under clock skew."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");

    // Confirm the check timestamp is genuinely later than the DB-recorded closure timestamp.
    let skewed: bool = sqlx::query_scalar(
        "SELECT c.checked_at > t.verified_at
         FROM checks c
         JOIN remediation_tasks t
           ON (t.workspace_id, t.id) = (c.workspace_id, $3)
         WHERE c.workspace_id = $1 AND c.id = $2",
    )
    .bind(&w)
    .bind(&skewed_check)
    .bind(tid.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(
        skewed,
        "expected checked_at > verified_at for clock-skew simulation"
    );

    // The exact settled failed check must not resurface in My work despite checked_at > verified_at.
    let (status, work) = f.call("/api/my-work", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert!(
        find_my_work_item(&work, "failed_check", &skewed_check).is_none(),
        "settled check resurfaced under clock skew: {work}"
    );
    assert!(find_my_work_item(&work, "remediation_task", &tid).is_none());

    // Opening a duplicate task on that exact skewed check is also refused.
    let (status, dup) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "dup-skewed",
                &skewed_check,
                "operator",
                &due_in(14),
            )),
        )
        .await;
    assert_eq!(
        (status, dup["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );

    // A genuinely newer failure after reconnect still surfaces in My work.
    let (status, _) = f
        .call(
            "/api/connectors/inventory/github/reconnect",
            &operator,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let newer_check = f
        .record_rule_run(
            BRANCH_PROTECTED,
            "987",
            "northwind/api",
            Utc::now() + Duration::seconds(60),
            Outcome::Failed,
        )
        .await;
    let (status, work_after) = f.call("/api/my-work", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{work_after}");
    assert!(
        find_my_work_item(&work_after, "failed_check", &newer_check).is_some(),
        "newer post-reconnect failure should surface in My work: {work_after}"
    );
}
