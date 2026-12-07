use std::{num::NonZeroU64, process::Command, sync::Arc};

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
    slack_connector::rules::ADMINS_TWO_FACTOR,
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
    let app = crate::handoff_package::signed_app(state, Path::new("unused")).layer(Extension(
        google_routes::Config::fixture(workspace.clone(), "/run/secrets/google_client_secret"),
    ));
    DisconnectedFixture {
        pool,
        app,
        workspace,
    }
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
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;

    // 1. Slack connector task: disconnected Slack (no slack_connections row + latest health not_configured).
    let slack_failed = f
        .record_rule_run(
            ADMINS_TWO_FACTOR,
            "T01NORTHWIND",
            "Northwind Slack",
            Utc::now() - Duration::hours(2),
            Outcome::Failed,
        )
        .await;
    let (status, slack_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "open-slack",
                &slack_failed,
                "operator",
                &due_in(7),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_task}");
    let slack_tid = slack_task["id"].as_str().unwrap().to_owned();

    // Without a not_configured disconnect event, Slack task cannot close without proof.
    let (status, body) = f
        .call(
            &format!("/api/remediations/{slack_tid}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Before disconnect."})),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );

    // Record Slack disconnect health event (matching slack_connector::routes::disconnect).
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state)
         VALUES ($1, 'slack', 'not_configured')",
    )
    .bind(&w)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, slack_disc) = f
        .call(&format!("/api/remediations/{slack_tid}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_disc}");
    assert_eq!(slack_disc["connectorDisconnected"], true);
    assert!(slack_disc["connectorDisconnectedAt"].is_string());

    let (status, slack_closed) = f
        .call(
            &format!("/api/remediations/{slack_tid}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Slack disconnected."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{slack_closed}");
    assert_eq!(slack_closed["status"], "closed_without_proof");
    assert_eq!(slack_closed["closedBy"], "without_proof");

    // 2. Legacy github_scheduled_check task: disconnecting GitHub marks it disconnected and lets it close without proof.
    let legacy_tid: i64 = sqlx::query_scalar(
        "WITH schedule AS (
             INSERT INTO github_check_schedules (workspace_id, installation_id, repository_id, start_at,
                                                 interval_hours, enabled, next_due_at)
             VALUES ($1, 7, 61, statement_timestamp() - interval '2 days', 24, true, statement_timestamp())
             RETURNING workspace_id),
         c AS (
             INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, 'github-approval-' || md5($1) || md5($1 || 'legacy'), 'Change approval', 'Fixture',
                    'northwind/api', statement_timestamp() - interval '1 day', 'failed', 'rule'
             FROM schedule RETURNING id),
         run AS (
             INSERT INTO github_scheduled_check_runs (workspace_id, id, installation_id, repository_id, due_at,
                                                      window_from, rule_version, outcome, complete)
             SELECT $1, 1, 7, 61, statement_timestamp() - interval '1 day',
                    statement_timestamp() - interval '2 days', 'v1', 'failed', true
             FROM schedule RETURNING id),
         link AS (
             INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             SELECT $1, run.id, c.id FROM run, c RETURNING run_id, check_id)
         INSERT INTO github_remediations (workspace_id, failure_run_id, failure_check_id, owner_member_id,
                                          opened_by, assigned_by)
         SELECT $1, run_id, check_id, 'operator', 'operator', 'operator' FROM link RETURNING id",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_remediation_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'operator')",
    )
    .bind(&w)
    .bind(legacy_tid)
    .execute(&f.pool)
    .await
    .unwrap();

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

    // Legacy /api/remediations/github still reads cleanly and verify refuses with Conflict.
    let (status, legacy_page) = f.call("/api/remediations/github", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{legacy_page}");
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
}
