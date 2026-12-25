use std::{num::NonZeroU64, sync::Arc, time::Duration as StdDuration};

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
    github_tests::rules::BRANCH_PROTECTED,
    github_transport::{AppCredentials, GitHubTransport},
    google_routes,
    slack_connector::{
        client::Slack,
        rules::ADMINS_TWO_FACTOR,
        tests::contract::{FakeSlack, token_file_config},
    },
};

struct DisconnectedFixture {
    pool: PgPool,
    app: Router,
    workspace: String,
}

fn rsa_pem() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

async fn connected_fixture() -> DisconnectedFixture {
    connected_fixture_with_slack(None).await
}

async fn connected_fixture_with_slack(slack: Option<Slack>) -> DisconnectedFixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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

/// A test fails, then passes with a resource left out of it, then fails on another resource. The task
/// on the first failure stays open, and still the new failure waits in My work and gets a task of its
/// own from the job. The first task closes without proof, and nothing says the connector was
/// disconnected.
async fn a_failure_over_without_proof_hides_no_later_one(f: &DisconnectedFixture, operator: &str) {
    let w = &f.workspace;
    let rule = ADMINS_TWO_FACTOR;
    let run = |hours: i64, outcome| {
        f.record_rule_run(
            rule,
            "T01",
            "Northwind",
            Utc::now() - Duration::hours(hours),
            outcome,
        )
    };
    sqlx::query(
        "INSERT INTO test_owners (workspace_id, rule_id, owner_member_id, set_by_member_id)
         VALUES ($1, $2, 'operator', 'operator')",
    )
    .bind(w)
    .bind(rule.id)
    .execute(&f.pool)
    .await
    .unwrap();
    let first = run(5, Outcome::Failed).await;
    let open = || crate::test_owners::open_for_workspace(&f.pool, w);
    assert_eq!(open().await.unwrap(), 1);

    let passed = run(4, Outcome::Passed).await;
    let second = run(3, Outcome::Failed).await;
    sqlx::query(
        "WITH listed AS (
             INSERT INTO assets (workspace_id, kind, provider, source, provider_id, name, state,
                                 details, first_seen_at, last_seen_at, changed_at)
             VALUES ($1, 'system', 'aws', 'example', 'trial', 'trial', 'active', '{}', now(), now(), now())
             RETURNING id
         ), decided AS (
             INSERT INTO asset_events (workspace_id, asset_id, at, event, after, member_id)
             SELECT $1, id, now(), 'left_out_of_tests', '{\"reason\": \"A trial.\"}', 'operator' FROM listed
             RETURNING asset_id, id
         ), left_out AS (
             INSERT INTO connector_check_left_out (workspace_id, check_id, asset_id, event_id)
             SELECT $1, check_id, asset_id, id FROM decided, unnest(ARRAY[$3, $4]) AS check_id
         )
         INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at, left_out)
         VALUES ($1, $2, 'slack', now() - interval '210 minutes', true)",
    )
    .bind(w)
    .bind(&first)
    .bind(&passed)
    .bind(&second)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, work) = f.call("/api/my-work", operator, None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let failed_checks: Vec<Value> = work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap().clone())
        .filter(|item| item["kind"] == "failed_check")
        .map(|item| item["checkId"].clone())
        .collect();
    assert_eq!(failed_checks, [json!(second)], "{work}");

    let of_check = |check: String| async move {
        let (status, tasks) = f
            .call(
                &format!("/api/remediations?checkId={check}"),
                operator,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{tasks}");
        tasks["tasks"].as_array().unwrap().clone()
    };
    assert!(of_check(second.clone()).await.is_empty());
    assert_eq!(open().await.unwrap(), 1);
    let new = of_check(second.clone()).await;
    assert_eq!(new.len(), 1);
    assert_eq!(new[0]["checkId"], second.as_str());

    let old = of_check(first.clone()).await.pop().unwrap();
    assert_eq!(old["connectorDisconnected"], false);
    assert!(old["resourcesLeftOutAt"].is_string(), "{old}");
    let (status, closed) = f
        .call(
            &format!("/api/remediations/{}/close", old["id"].as_str().unwrap()),
            operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "A trial."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "closed_without_proof");
    assert_eq!(closed["closedConnectorDisconnectedAt"], Value::Null);
    assert!(closed["closedResourcesLeftOutAt"].is_string(), "{closed}");

    // The closure settles nothing that failed after the resource was left out.
    let (status, due) = f
        .call(
            &format!("/api/remediations/due-dates?sourceKind=connector_check&sourceId={second}"),
            operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{due}");
    assert_eq!(of_check(second.clone()).await.len(), 1);
    let (status, listed) = f
        .call(
            &format!("/api/remediations?checkId={second}"),
            operator,
            None,
        )
        .await;
    assert_eq!(
        (status, &listed["takesTask"]),
        (StatusCode::OK, &json!(true))
    );

    let mut tx = f.pool.begin().await.unwrap();
    for (check, closures) in [(&first, 1), (&second, 0)] {
        let found = crate::remediation_tasks::store::closures_without_proof(&mut tx, w, check)
            .await
            .unwrap();
        assert_eq!(found.len(), closures);
        assert!(found.iter().all(|closure| {
            closure.connector_disconnected_at.is_none() && closure.resources_left_out_at.is_some()
        }));
    }
    drop(tx);

    // A run with nothing to test ends a failure only when it left out what had failed: `server`
    // failed and another one was left out, or the service it uses failed and both runs left it out.
    let trial: i64 =
        sqlx::query_scalar("SELECT id FROM assets WHERE workspace_id = $1 AND name = 'trial'")
            .bind(w)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    for (target, failing, alone, first_left_out, discovered_days_ago) in [
        ("T02", json!([{"id": "server"}]), false, false, 20),
        ("T03", json!([]), true, true, 1),
    ] {
        let run = |days: i64, outcome| {
            f.record_rule_run(
                rule,
                target,
                "Northwind",
                Utc::now() - Duration::days(days),
                outcome,
            )
        };
        let old = run(20, Outcome::Failed).await;
        let untested = run(15, Outcome::NotApplicable).await;
        let new = run(1, Outcome::Failed).await;
        sqlx::query(
            "UPDATE connector_check_records
             SET record = jsonb_set(record, '{failingResources}', $2)
             WHERE workspace_id = $1 AND check_id IN ($3, $4)",
        )
        .bind(w)
        .bind(&failing)
        .bind(&old)
        .bind(&new)
        .execute(&f.pool)
        .await
        .unwrap();
        let mut left_out = vec![(&untested, alone), (&new, false)];
        if first_left_out {
            left_out.push((&old, alone));
        }
        for (check, alone) in left_out {
            sqlx::query(
                "INSERT INTO connector_check_left_out
                     (workspace_id, check_id, asset_id, event_id, alone, failed)
                 SELECT workspace_id, $2, asset_id, id, $4,
                        CASE WHEN $2 = $5 AND NOT $4 THEN '[\"other\"]'::jsonb ELSE '[]' END
                 FROM asset_events WHERE (workspace_id, asset_id) = ($1, $3)",
            )
            .bind(w)
            .bind(check)
            .bind(trial)
            .bind(alone)
            .bind(&untested)
            .execute(&f.pool)
            .await
            .unwrap();
        }
        let (status, due) = f
            .call(
                &format!("/api/remediations/due-dates?sourceKind=connector_check&sourceId={new}"),
                operator,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{due}");
        let discovered = (Utc::now() - Duration::days(discovered_days_ago)).date_naive();
        assert_eq!(due["discoveredOn"], json!(discovered), "{target}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn closed_without_proof_bounds_post_reconnect_failures_and_refuses_duplicate_task() {
    let f = connected_fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator).await;
    let auditor = f.login(&w, "auditor", Role::Reviewer).await;

    a_failure_over_without_proof_hides_no_later_one(&f, &operator).await;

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
    let (status, listed) = f
        .call(&format!("/api/remediations?checkId={c1}"), &operator, None)
        .await;
    assert_eq!(
        (status, &listed["takesTask"]),
        (StatusCode::OK, &json!(false))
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
