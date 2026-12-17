use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool, postgres::PgConnectOptions};
use tokio::sync::OnceCell;
use tower::ServiceExt;

use super::{WORKSPACE, content, roster};
use crate::{
    AppState,
    access::{self, AccessPolicy, OidcSessionPolicy, Role},
};

mod evidence_directory;
mod existing_work;

const ORIGIN: &str = "http://127.0.0.1:3000";
const ROSTER_PATH: &str = "/api/example/roster";
const SWITCH_PATH: &str = "/api/example/session";

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), content::RESPONSE_LIMIT)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn session_cookie(response: &axum::response::Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn switch_to(app: &Router, cookie: Option<&str>, member: &str) -> axum::response::Response {
    send(
        app,
        "POST",
        SWITCH_PATH,
        cookie,
        Some(json!({ "memberId": member })),
    )
    .await
}

async fn signed_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        app,
        "POST",
        "/api/session",
        None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    session_cookie(&response)
}

/// Process-local one-time seed for the approval example workspace (roster, example snapshots,
/// role content, program, and private evidence document). Runs once under the exclusive
/// `WORKSPACE` advisory lock and drops the temporary evidence directory once seeding finishes.
static EXAMPLE_SEEDED: OnceCell<()> = OnceCell::const_new();

async fn ensure_example_seeded(url: &str, pool: &PgPool) {
    EXAMPLE_SEEDED
        .get_or_init(|| async {
            let _turn = crate::test_support::acquire_serialized_test_turn(url, WORKSPACE).await;
            super::seed(pool, None).await.unwrap();
            let documents = tempfile::tempdir().unwrap();
            let mut seeded_state = state(pool, true);
            seeded_state.evidence_store = Some(
                crate::evidence_store::EvidenceStore::create(documents.path().join("evidence"))
                    .unwrap(),
            );
            content::seed(&seeded_state).await.unwrap();
        })
        .await;
}

async fn acquire_shared_example_turn(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("lock_timeout", "0")]);
    let mut connection = PgConnection::connect_with(&options).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock_shared(hashtext($1))")
        .bind(WORKSPACE)
        .execute(&mut connection)
        .await
        .unwrap();
    connection
}

/// Exclusive turn on the fixed example workspace for tests that mutate the roster/events,
/// snapshot exact event counts, or test restart seeding directly.
async fn example_pool() -> (PgPool, PgConnection) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    ensure_example_seeded(&url, &pool).await;
    let turn = crate::test_support::acquire_serialized_test_turn(&url, WORKSPACE).await;
    (pool, turn)
}

/// Shared reader turn on the already-seeded example workspace so read-only content tests and
/// isolated random-member tests run concurrently while staying mutually excluded from exclusive
/// workspace mutators (`pg_advisory_lock` vs `pg_advisory_lock_shared`).
async fn shared_example_pool() -> (PgPool, PgConnection) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    ensure_example_seeded(&url, &pool).await;
    let turn = acquire_shared_example_turn(&url).await;
    (pool, turn)
}

fn state(pool: &PgPool, example: bool) -> AppState {
    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access.approval_example = example;
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access,
        oidc: None,
        github: None,
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn roster_is_empty_and_switch_is_absent_outside_example_mode_or_with_oidc() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let default_app = crate::app(state(&pool, false), Path::new("unused"));
    let mut with_oidc = state(&pool, true);
    with_oidc.access.oidc = Some(OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture".into(),
        generation: 1,
    });
    let oidc_app = crate::app(with_oidc, Path::new("unused"));
    let mut public_demo = state(&pool, true);
    public_demo.access.public_demo = true;
    let public_demo_app = crate::app(public_demo, Path::new("unused"));
    for app in [&default_app, &oidc_app, &public_demo_app] {
        assert_eq!(
            send(app, "GET", ROSTER_PATH, None, None).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            switch_to(app, None, roster::OPERATOR).await.status(),
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn switch_enters_only_roster_members_and_ends_the_previous_session() {
    let (pool, _turn) = example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));

    let roster_response = send(&app, "GET", ROSTER_PATH, None, None).await;
    assert_eq!(roster_response.status(), StatusCode::OK);
    let listed = json_body(roster_response).await;
    assert_eq!(listed["workspaceId"], WORKSPACE);
    assert_eq!(listed["members"].as_array().unwrap().len(), 4);
    for member in listed["members"].as_array().unwrap() {
        let name = member["displayName"].as_str().unwrap();
        assert!(!name.is_empty());
        assert_ne!(name, member["memberId"].as_str().unwrap());
    }

    let real_operator = signed_in(&app, &pool, WORKSPACE, "real-operator", Role::Operator).await;
    let outsider = access::random_token().unwrap();
    signed_in(&app, &pool, &outsider, "outsider", Role::Operator).await;
    for refused in ["real-operator", "outsider", "", "example-unknown"] {
        let response = switch_to(&app, Some(&real_operator), refused).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{refused}");
        assert!(response.headers().get(header::SET_COOKIE).is_none());
    }
    assert_eq!(
        send(&app, "GET", "/api/session", Some(&real_operator), None)
            .await
            .status(),
        StatusCode::OK,
        "a refused switch keeps the current session"
    );

    let foreign_origin = Request::post(SWITCH_PATH)
        .header(header::ORIGIN, "http://127.0.0.1:9")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "memberId": roster::REVIEWER }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let mut previous = real_operator.clone();
    let mut previous_member = "real-operator";
    for member in roster::ROSTER {
        let response = switch_to(&app, Some(&previous), member.member_id).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let cookie = session_cookie(&response);
        assert_eq!(
            send(&app, "GET", "/api/session", Some(&previous), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let session = json_body(send(&app, "GET", "/api/session", Some(&cookie), None).await).await;
        assert_eq!(session["memberId"], member.member_id);
        assert_eq!(session["workspaceId"], WORKSPACE);
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM access_events
             WHERE workspace_id = $1 AND kind = 'example_role_switched'
               AND member_id = $2 AND previous_member_id = $3)",
        )
        .bind(WORKSPACE)
        .bind(member.member_id)
        .bind(previous_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(recorded, "{previous_member} -> {}", member.member_id);
        previous = cookie;
        previous_member = member.member_id;
    }

    let operator = switch_to(&app, Some(&previous), roster::OPERATOR).await;
    let operator = session_cookie(&operator);
    let default_activity = json_body(
        send(
            &app,
            "GET",
            "/api/workspace/activity",
            Some(&operator),
            None,
        )
        .await,
    )
    .await;
    assert!(
        !default_activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "example_role_switched"),
        "default Changes activity must exclude example_role_switched: {default_activity}"
    );

    for path in [
        "/api/workspace/activity?recordType=member",
        "/api/workspace/activity?reads=include",
    ] {
        let activity = json_body(send(&app, "GET", path, Some(&operator), None).await).await;
        assert!(
            activity["events"].as_array().unwrap().iter().any(|event| {
                event["kind"] == "example_role_switched"
                    && event["memberId"] == roster::OPERATOR
                    && event["previousMemberId"] == roster::PARTICIPANT
            }),
            "{path} must include example_role_switched: {activity}"
        );
    }

    let anonymous = switch_to(&app, None, roster::TESTER).await;
    assert_eq!(anonymous.status(), StatusCode::NO_CONTENT);

    let stored_role = |role: &'static str| {
        sqlx::query(
            "UPDATE workspace_members SET role = $3::workspace_role
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(WORKSPACE)
        .bind(roster::TESTER)
        .bind(role)
    };
    stored_role("operator").execute(&pool).await.unwrap();
    let mismatched = switch_to(&app, Some(&operator), roster::TESTER).await;
    stored_role("tester").execute(&pool).await.unwrap();
    assert_eq!(mismatched.status(), StatusCode::NOT_FOUND);
    assert!(mismatched.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        send(&app, "GET", "/api/session", Some(&operator), None)
            .await
            .status(),
        StatusCode::OK,
        "a refused switch keeps the current session"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_request_list_shows_ready_stale_and_not_applicable_requests() {
    let (pool, _turn) = shared_example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let operator = session_cookie(&switch_to(&app, None, roster::OPERATOR).await);
    let list = json_body(
        send(
            &app,
            "GET",
            "/api/audit-request-lists/soc2-security",
            Some(&operator),
            None,
        )
        .await,
    )
    .await;
    let readiness = |id: &str| {
        list["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|request| request["id"] == id)
            .unwrap()["readiness"]
            .clone()
    };
    // Evidence ages only forward, so these hold whatever the clock says.
    assert_eq!(readiness("emergency-changes"), "not_applicable");
    assert_eq!(readiness("vulnerability-scans"), "stale");
    assert_ne!(readiness("physical-security"), "missing");
    assert!(list["counts"]["notApplicable"].as_u64().unwrap() >= 1);
    assert!(list["counts"]["stale"].as_u64().unwrap() >= 1);
    assert!(
        list["counts"]["ready"].as_u64().unwrap() + list["counts"]["dueSoon"].as_u64().unwrap()
            >= 1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_example_role_starts_with_assigned_content() {
    let (pool, _turn) = shared_example_pool().await;
    let state = state(&pool, true);
    content::seed(&state).await.unwrap();
    content::seed(&state).await.unwrap();
    let app = crate::app(state, Path::new("unused"));
    let enter = |member: &'static str| {
        let app = app.clone();
        async move { session_cookie(&switch_to(&app, None, member).await) }
    };

    let reviewer = enter(roster::REVIEWER).await;
    let engagements =
        json_body(send(&app, "GET", "/api/audit-engagements", Some(&reviewer), None).await).await;
    let engagement = engagements["engagements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engagement| engagement["state"] == "in_review")
        .unwrap();
    let detail = json_body(
        send(
            &app,
            "GET",
            &format!(
                "/api/audit-engagements/{}",
                engagement["id"].as_str().unwrap()
            ),
            Some(&reviewer),
            None,
        )
        .await,
    )
    .await;
    assert!(!detail["selections"].as_array().unwrap().is_empty());
    let open_follow_ups: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagement_feedback f
         WHERE f.workspace_id = $1 AND f.kind = 'follow_up' AND NOT EXISTS (
             SELECT 1 FROM audit_engagement_feedback r
             WHERE r.workspace_id = f.workspace_id AND r.follow_up_id = f.id AND r.kind = 'resolution')",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_follow_ups, 1);

    let tester = enter(roster::TESTER).await;
    let findings =
        json_body(send(&app, "GET", "/api/external-findings", Some(&tester), None).await).await;
    assert!(
        findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["testerMemberId"] == roster::TESTER)
    );

    let participant = enter(roster::PARTICIPANT).await;
    let assigned = json_body(
        send(
            &app,
            "GET",
            "/api/policy-acknowledgements",
            Some(&participant),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(assigned["assignments"].as_array().unwrap().len(), 1);

    let feedback = json_body(
        send(
            &app,
            "GET",
            &format!(
                "/api/audit-engagements/{}/feedback",
                engagement["id"].as_str().unwrap()
            ),
            Some(&reviewer),
            None,
        )
        .await,
    )
    .await;
    let entries = feedback["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .filter(|entry| entry["kind"] == "disposition")
            .count()
            >= 2
    );
    assert!(entries.iter().any(|entry| entry["kind"] == "response"));

    let reports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM external_finding_reports WHERE workspace_id = $1 AND recorded_by_member_id = $2",
    )
    .bind(WORKSPACE)
    .bind(roster::TESTER)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reports, 1);

    let operator = enter(roster::OPERATOR).await;
    let work = json_body(send(&app, "GET", "/api/my-work", Some(&operator), None).await).await;
    assert!(work["groups"]["overdue"]["total"].as_i64().unwrap() > 0);
    let attention = json_body(
        send(
            &app,
            "GET",
            "/api/workspace/readiness/needs-attention",
            Some(&operator),
            None,
        )
        .await,
    )
    .await;
    assert!(
        attention["groups"]["overdueReviews"]["total"]
            .as_i64()
            .unwrap()
            > 0
    );
}

async fn operator(app: &Router) -> String {
    session_cookie(&switch_to(app, None, roster::OPERATOR).await)
}

fn member_write(actor: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": WORKSPACE,
        "memberId": actor,
        "requestId": access::random_token().unwrap(),
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

async fn member_call(app: &Router, cookie: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let response = send(app, "POST", path, Some(cookie), Some(body)).await;
    let status = response.status();
    (status, json_body(response).await)
}

async fn workspace_count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE workspace_id = $1"
    )))
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn stored_role(pool: &PgPool, member: &str) -> Option<Role> {
    sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(WORKSPACE)
    .bind(member)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn add_member(app: &Router, cookie: &str, role: &str) -> String {
    let member = format!("analyst-{}", &access::random_token().unwrap()[..12]);
    let (status, added) = member_call(
        app,
        cookie,
        "/api/members",
        member_write(
            roster::OPERATOR,
            json!({ "newMemberId": member, "displayName": "Amara Nwosu", "role": role }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["member"]["exampleRoster"], false);
    member
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn member_management_refuses_example_roster_members() {
    let (pool, _turn) = example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let cookie = operator(&app).await;

    let listed = json_body(send(&app, "GET", "/api/members", Some(&cookie), None).await).await;
    for member in roster::ROSTER {
        let row = listed["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["memberId"] == member.member_id)
            .unwrap();
        assert_eq!(row["exampleRoster"], true, "{}", member.member_id);
        assert_eq!(row["displayName"], member.display_name);
    }

    let events = workspace_count(&pool, "access_events").await;
    let codes = workspace_count(&pool, "access_codes").await;
    let requests = workspace_count(&pool, "workspace_member_requests").await;
    for member in roster::ROSTER {
        let other_role = if member.role == Role::Reviewer {
            "tester"
        } else {
            "reviewer"
        };
        let writes = [
            ("role", json!({ "role": other_role })),
            ("deactivate", json!({})),
            ("access-code", json!({})),
        ];
        for (action, extra) in writes {
            let (status, body) = member_call(
                &app,
                &cookie,
                &format!("/api/members/{}/{action}", member.member_id),
                member_write(roster::OPERATOR, extra),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "{action} {}",
                member.member_id
            );
            assert_eq!(body["error"], "example_roster_member");
        }
        assert!(stored_role(&pool, member.member_id).await == Some(member.role));
    }
    assert_eq!(workspace_count(&pool, "access_events").await, events);
    assert_eq!(workspace_count(&pool, "access_codes").await, codes);
    assert_eq!(
        workspace_count(&pool, "workspace_member_requests").await,
        requests
    );
    assert_eq!(
        send(&app, "GET", "/api/session", Some(&cookie), None)
            .await
            .status(),
        StatusCode::OK,
        "the operator keeps its session"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn members_added_in_the_example_stay_manageable() {
    let (pool, _turn) = shared_example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let cookie = operator(&app).await;
    let member = add_member(&app, &cookie, "reviewer").await;

    let (status, changed) = member_call(
        &app,
        &cookie,
        &format!("/api/members/{member}/role"),
        member_write(roster::OPERATOR, json!({ "role": "tester" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert!(stored_role(&pool, &member).await == Some(Role::Tester));

    let (status, reissued) = member_call(
        &app,
        &cookie,
        &format!("/api/members/{member}/access-code"),
        member_write(roster::OPERATOR, json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reissued}");
    assert!(reissued["accessCode"]["code"].is_string());

    let (status, ended) = member_call(
        &app,
        &cookie,
        &format!("/api/members/{member}/deactivate"),
        member_write(roster::OPERATOR, json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert!(stored_role(&pool, &member).await.is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restart_seeding_restores_the_roster_and_keeps_removed_members_removed() {
    let (pool, _turn) = example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let cookie = operator(&app).await;
    let removed = add_member(&app, &cookie, "participant").await;
    let (status, _) = member_call(
        &app,
        &cookie,
        &format!("/api/members/{removed}/deactivate"),
        member_write(roster::OPERATOR, json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    sqlx::query(
        "UPDATE workspace_members SET role = 'reviewer' WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .execute(&pool)
    .await
    .unwrap();
    super::seed(&pool, None).await.unwrap();
    assert!(stored_role(&pool, roster::OPERATOR).await == Some(Role::Operator));

    let mut connection = pool.acquire().await.unwrap();
    crate::members::store::end_access(&mut connection, WORKSPACE, roster::OPERATOR, None)
        .await
        .unwrap();
    drop(connection);
    super::seed(&pool, None).await.unwrap();
    super::seed(&pool, None).await.unwrap();

    let roster_ids: Vec<&str> = roster::ROSTER
        .iter()
        .map(|member| member.member_id)
        .collect();
    let roster_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_members m
         JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND m.member_id = ANY($2) AND p.deactivated_at IS NULL",
    )
    .bind(WORKSPACE)
    .bind(&roster_ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(roster_rows, 4);
    for member in roster::ROSTER {
        assert!(stored_role(&pool, member.member_id).await == Some(member.role));
        let name: Option<String> = sqlx::query_scalar(
            "SELECT display_name FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(WORKSPACE)
        .bind(member.member_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(name.as_deref(), Some(member.display_name));
    }

    assert!(stored_role(&pool, &removed).await.is_none());
    let (profiles, deactivated, added): (i64, i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2),
             (SELECT count(*) FROM workspace_member_profiles
              WHERE workspace_id = $1 AND member_id = $2 AND deactivated_at IS NOT NULL),
             (SELECT count(*) FROM access_events
              WHERE workspace_id = $1 AND member_id = $2 AND kind = 'member_added')",
    )
    .bind(WORKSPACE)
    .bind(&removed)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((profiles, deactivated, added), (1, 1, 1));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_workspace_has_its_name_that_a_restart_keeps_changed() {
    let (pool, _turn) = example_pool().await;
    let name = || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT display_name FROM workspaces WHERE id = $1")
            .bind(WORKSPACE)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(name().await.as_deref(), Some(roster::WORKSPACE_NAME));

    sqlx::query("UPDATE workspaces SET display_name = 'Renamed by an administrator' WHERE id = $1")
        .bind(WORKSPACE)
        .execute(&pool)
        .await
        .unwrap();
    super::seed(&pool, None).await.unwrap();
    assert_eq!(name().await.as_deref(), Some("Renamed by an administrator"));

    sqlx::query("UPDATE workspaces SET display_name = NULL WHERE id = $1")
        .bind(WORKSPACE)
        .execute(&pool)
        .await
        .unwrap();
    super::seed(&pool, None).await.unwrap();
    assert_eq!(name().await.as_deref(), Some(roster::WORKSPACE_NAME));
}

/// Every table the example content writes, so a repeated seed can be compared with the first.
const SEEDED_TABLES: [&str; 59] = [
    "vulnerabilities",
    "incidents",
    "change_records",
    "trust_center_documents",
    "program_policy_publications",
    "vendor_signal_domains",
    "framework_packs",
    "framework_pack_activations",
    "framework_requirement_mappings",
    "control_adoptions",
    "control_adoption_entries",
    "program_controls",
    "program_control_revisions",
    "program_scope_entries",
    "program_risks",
    "program_risk_revisions",
    "risk_treatment_controls",
    "control_scope_links",
    "control_evidence_links",
    "control_evidence_requests",
    "audit_engagements",
    "audit_engagement_feedback",
    "external_findings",
    "external_finding_reports",
    "program_policies",
    "program_policy_revisions",
    "policy_acknowledgement_assignments",
    "evidence_documents",
    "evidence_document_versions",
    "control_document_pins",
    "control_evidence_item_revisions",
    "control_evidence_item_documents",
    "program_applicability_statements",
    "applicability_statement_entries",
    "applicability_statement_receipt_links",
    "internal_audits",
    "internal_audit_revisions",
    "internal_audit_findings",
    "management_reviews",
    "management_review_revisions",
    "management_review_actions",
    "nonconformities",
    "nonconformity_revisions",
    "remediation_tasks",
    "audit_engagement_internal_audits",
    "audit_engagement_management_reviews",
    "audit_engagement_nonconformities",
    "policy_directory_people",
    "audit_engagement_populations",
    "audit_engagement_population_rows",
    "audit_engagement_population_draws",
    "processing_activities",
    "processing_activity_revisions",
    "gdpr_workspace_profiles",
    "audit_engagement_requests",
    "audit_engagement_request_messages",
    "audit_engagement_request_answers",
    "audit_engagement_phases",
    "test_owners",
];

async fn seeded_counts(pool: &PgPool) -> Vec<i64> {
    let mut counts = Vec::with_capacity(SEEDED_TABLES.len());
    for table in SEEDED_TABLES {
        counts.push(workspace_count(pool, table).await);
    }
    counts
}

async fn get(app: &Router, cookie: &str, path: &str) -> Value {
    let response = send(app, "GET", path, Some(cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    json_body(response).await
}

fn items<'a>(value: &'a Value, key: &str) -> &'a Vec<Value> {
    value[key].as_array().unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_program_is_seeded_once_and_a_restart_adds_nothing() {
    let (pool, _turn) = example_pool().await;
    let documents = tempfile::tempdir().unwrap();
    let mut state = state(&pool, true);
    state.evidence_store = Some(
        crate::evidence_store::EvidenceStore::create(documents.path().join("evidence")).unwrap(),
    );
    content::seed(&state).await.unwrap();
    for (table, minimum) in [
        ("vulnerabilities", 3),
        ("incidents", 2),
        ("change_records", 2),
        ("trust_center_documents", 2),
        ("program_policy_publications", 7),
    ] {
        assert!(workspace_count(&pool, table).await >= minimum, "{table}");
    }
    let first = seeded_counts(&pool).await;
    super::seed(&pool, None).await.unwrap();
    content::seed(&state).await.unwrap();
    assert_eq!(seeded_counts(&pool).await, first);
    // The audit team has shared populations to sample, and has drawn from one.
    assert!(workspace_count(&pool, "audit_engagement_populations").await >= 2);
    assert!(workspace_count(&pool, "audit_engagement_population_draws").await >= 1);
    // The pull request population is named and covers the period up to the last collection.
    let (label, completeness): (String, String) = sqlx::query_as(
        "SELECT source_label, completeness FROM audit_engagement_populations
         WHERE workspace_id = $1 AND kind = 'github_merged_pull_requests'",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!label.starts_with("Repository "), "{label}");
    assert_eq!(completeness, "complete");
    // The audit team's request list has a request in every state but withdrawn, three of them
    // about sampled rows: the draw opened one for each sampled joiner.
    let states: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT state, count(*), count(sample_ordinal) FROM audit_engagement_requests
         WHERE workspace_id = $1 GROUP BY state ORDER BY state",
    )
    .bind(WORKSPACE)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        states,
        [
            ("accepted".to_owned(), 1, 1),
            ("in_review".to_owned(), 1, 0),
            ("open".to_owned(), 4, 1),
            ("returned".to_owned(), 1, 1),
            ("submitted".to_owned(), 1, 0),
        ],
    );

    // The operator owns a failing test, and the task the job opens for it is already open. The
    // task's owner is not compared: another test in this file ends the operator's membership,
    // which clears the owner of their tasks, as it does when someone leaves.
    let owner: (String, String) =
        sqlx::query_as("SELECT rule_id, owner_member_id FROM test_owners WHERE workspace_id = $1")
            .bind(WORKSPACE)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        owner,
        (
            "aws-iam-admin-users-mfa".to_owned(),
            roster::OPERATOR.to_owned()
        )
    );
    let automatic: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remediation_tasks
         WHERE workspace_id = $1 AND opened_automatically AND fixed_at IS NULL",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(automatic, 1);

    let app = crate::app(state, Path::new("unused"));
    let operator = operator(&app).await;
    let packs = get(&app, &operator, "/api/framework-packs").await;
    let active: Vec<&Value> = items(&packs, "packs")
        .iter()
        .filter(|pack| pack["active"] == true)
        .collect();
    assert_eq!(
        active.len(),
        1 + super::program_content::MORE_FRAMEWORKS.len()
    );
    assert!(active.iter().all(|pack| pack["origin"] == "shipped"));

    for pack in active {
        let figure = &pack["readiness"];
        let percent = figure["percent"].as_i64().unwrap();
        assert!(
            (1..100).contains(&percent),
            "{}: {figure}",
            pack["framework"]
        );
    }
    let trust = get(&app, &operator, "/api/trust-center").await;
    for access in ["public", "on_request"] {
        assert!(
            items(&trust, "documents")
                .iter()
                .any(|row| row["access"] == access && row["status"] == "published")
        );
    }
    let controls = get(&app, &operator, "/api/controls").await;
    assert!(!items(&controls, "controls").is_empty());
    let adopted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_adoption_entries WHERE workspace_id = $1 AND control_id IS NOT NULL",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    let owned_elsewhere: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_controls WHERE workspace_id = $1 AND owner_member_id <> $2",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(adopted > 1);
    assert_eq!(owned_elsewhere, 0, "only operators own controls");

    assert_eq!(
        items(&get(&app, &operator, "/api/program/risks").await, "risks").len(),
        5
    );
    assert_eq!(
        items(&get(&app, &operator, "/api/program/scope").await, "entries").len(),
        5
    );
    assert_eq!(
        items(&get(&app, &operator, "/api/vendors").await, "vendors").len(),
        super::program_content::VENDORS.len()
    );
    let linked: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM control_evidence_links WHERE workspace_id = $1),
                (SELECT count(*) FROM control_scope_links WHERE workspace_id = $1),
                (SELECT count(*) FROM risk_treatment_controls WHERE workspace_id = $1)",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(linked.0 > 0 && linked.1 > 0 && linked.2 >= 5, "{linked:?}");

    // The GDPR overview reads the project's own records of processing and its role.
    let gdpr = get(&app, &operator, "/api/gdpr/readiness").await;
    assert_eq!(gdpr["packActivated"], true);
    assert_eq!(gdpr["processing"]["totalActive"], 3);
    assert_eq!(gdpr["processing"]["neverReviewed"], 1);
    assert_eq!(gdpr["profile"]["role"], "controller");
    assert!(gdpr["requests"]["total"].as_i64().unwrap() > 0);

    let statements = get(&app, &operator, "/api/program/applicability-statements").await;
    let statements = items(&statements, "statements");
    assert_eq!(statements.len(), 1);
    assert_eq!(statements[0]["entryCount"], 3);

    let access_review: String = sqlx::query_scalar(
        "SELECT control_id::text FROM control_adoption_entries
         WHERE workspace_id = $1 AND library_entry_id = 'access-review' AND control_id IS NOT NULL",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    let pins = get(
        &app,
        &operator,
        &format!("/api/controls/{access_review}/document-pins"),
    )
    .await;
    let pins = items(&pins, "pins");
    assert_eq!(pins.len(), 1);
    assert_eq!(
        pins[0]["digest"],
        format!(
            "sha256:{}",
            crate::evidence_store::sha256(super::program_content::DOCUMENT_CONTENT.as_bytes())
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_starts_with_overdue_work_by_the_example_clock() {
    let (pool, _turn) = shared_example_pool().await;
    let state = state(&pool, true);
    content::seed(&state).await.unwrap();
    let first_day = super::program::first_day(&pool).await.unwrap();
    let today: chrono::NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        crate::control_register::TODAY_UTC
    )))
    .fetch_one(&pool)
    .await
    .unwrap();
    let app = crate::app(state, Path::new("unused"));
    let operator = operator(&app).await;

    let work = get(&app, &operator, "/api/my-work").await;
    let due =
        |item: &Value| -> chrono::NaiveDate { item["dueOn"].as_str().unwrap().parse().unwrap() };
    let review = items(&work["groups"]["overdue"], "items")
        .iter()
        .find(|item| item["kind"] == "control_review")
        .unwrap();
    assert!(due(review) < first_day);

    let request = ["overdue", "dueToday", "dueSoon", "upcoming"]
        .iter()
        .flat_map(|group| items(&work["groups"][*group], "items"))
        .find(|item| item["kind"] == "evidence_request")
        .unwrap();
    assert_eq!(due(request), first_day);
    let requests = get(
        &app,
        &operator,
        &format!(
            "/api/controls/{}/evidence-requests",
            request["parentId"].as_str().unwrap()
        ),
    )
    .await;
    let listed = items(&requests, "requests")
        .iter()
        .find(|listed| listed["id"] == request["id"])
        .unwrap();
    assert_eq!(listed["overdue"], first_day < today);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_starts_two_policies_from_templates() {
    let (pool, _turn) = shared_example_pool().await;
    let state = state(&pool, true);
    content::seed(&state).await.unwrap();
    let app = crate::app(state, Path::new("unused"));
    let operator = operator(&app).await;

    let page = get(&app, &operator, "/api/program/policies").await;
    let started = |template: &str| {
        items(&page, "policies")
            .iter()
            .find(|policy| policy["template"]["id"] == template)
            .unwrap_or_else(|| panic!("no example policy from {template}: {page}"))
            .clone()
    };
    // The incident response policy is filled in, approved and in force.
    let incident = started("incident-response-policy");
    assert_eq!(incident["template"]["version"], 1);
    assert_eq!(incident["template"]["latestVersion"], 1);
    assert_eq!(incident["currentState"], "in_force");
    let id = incident["id"].as_str().unwrap();
    let detail = get(&app, &operator, &format!("/api/program/policies/{id}")).await;
    let text = detail["currentRevision"]["content"].as_str().unwrap();
    assert!(text.contains("Open Compliance"), "{text}");
    assert!(!text.contains("[Organization Name]"), "{text}");
    let links = get(
        &app,
        &operator,
        &format!("/api/program/policies/{id}/controls"),
    )
    .await;
    assert!(!items(&links, "links").is_empty(), "{links}");

    // The access control policy is a draft that still has two placeholders, so submitting it
    // lists them.
    let access = started("access-control-policy");
    assert_eq!(access["currentState"], "draft");
    let id = access["id"].as_str().unwrap();
    let (status, refused) = member_call(
        &app,
        &operator,
        &format!("/api/program/policies/{id}/revisions/1/submit"),
        json!({
            "workspaceId": super::WORKSPACE,
            "memberId": roster::OPERATOR,
            "requestId": "test-submit-template-draft",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(
        refused["placeholders"],
        json!([
            "[Identity Provider Name]",
            "[Offboarding Revocation Target - set by the operator]"
        ])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_soc2_readiness_is_below_full_for_a_failed_check_and_missing_evidence() {
    let (pool, _turn) = shared_example_pool().await;
    let state = state(&pool, true);
    content::seed(&state).await.unwrap();
    let app = crate::app(state, Path::new("unused"));
    let operator = operator(&app).await;
    let view = get(
        &app,
        &operator,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/readiness",
    )
    .await;
    let readiness = &view["readiness"];
    let figure = &readiness["figure"];
    let (met, applicable) = (
        figure["met"].as_i64().unwrap(),
        figure["applicable"].as_i64().unwrap(),
    );
    assert!(applicable > 0 && met < applicable, "{figure}");
    assert!(figure["percent"].as_i64().unwrap() < 100, "{figure}");
    // One pinned check failed, one lacked evidence and one control lacks evidence; all hold
    // SOC 2 back.
    for result in ["failed", "insufficient_evidence"] {
        assert!(
            items(&readiness["checks"], "missing")
                .iter()
                .any(|check| check["result"] == result),
            "{result}: {}",
            readiness["checks"]
        );
    }
    // SOC 2's required policies count, each listed until a linked policy is in force.
    let listed =
        crate::framework_packs::catalogue::required_policies("aicpa-soc2-security", "2017").len();
    assert!(listed > 0);
    let policies = &readiness["policies"];
    assert!(
        policies["total"].as_u64().unwrap() >= listed as u64,
        "{policies}"
    );
    assert!(
        items(policies, "missing")
            .iter()
            .filter(|gap| gap["required"] == true)
            .count()
            + usize::try_from(policies["met"].as_u64().unwrap()).unwrap()
            >= listed,
        "{policies}"
    );
    assert!(
        items(&readiness["controls"], "missing")
            .iter()
            .any(|control| control["freshness"]["state"] == "never_provided"),
        "{}",
        readiness["controls"]
    );
    // The framework list shows the same figure.
    let packs = get(&app, &operator, "/api/framework-packs").await;
    let soc2 = items(&packs, "packs")
        .iter()
        .find(|pack| pack["framework"] == "aicpa-soc2-security")
        .unwrap();
    assert_eq!(&soc2["readiness"], figure);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn signed_in_example_member_has_last_signed_in_at_in_members_directory() {
    let (pool, _turn) = example_pool().await;
    sqlx::query(
        "DELETE FROM access_events
         WHERE workspace_id = $1 AND kind IN ('signed_in', 'example_role_switched')",
    )
    .bind(WORKSPACE)
    .execute(&pool)
    .await
    .unwrap();
    let app = crate::app(state(&pool, true), Path::new("unused"));

    let operator_cookie = session_cookie(&switch_to(&app, None, roster::OPERATOR).await);
    let directory =
        json_body(send(&app, "GET", "/api/members", Some(&operator_cookie), None).await).await;
    let member_row = |dir: &Value, id: &str| {
        dir["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["memberId"] == id)
            .unwrap()
            .clone()
    };
    assert!(
        member_row(&directory, roster::OPERATOR)["lastSignedInAt"].is_string(),
        "signed-in operator should have lastSignedInAt: {directory}"
    );
    assert!(
        member_row(&directory, roster::REVIEWER)["lastSignedInAt"].is_null(),
        "unvisited reviewer should still have null lastSignedInAt: {directory}"
    );

    let reviewer_cookie =
        session_cookie(&switch_to(&app, Some(&operator_cookie), roster::REVIEWER).await);
    let back_cookie =
        session_cookie(&switch_to(&app, Some(&reviewer_cookie), roster::OPERATOR).await);
    let after_switch =
        json_body(send(&app, "GET", "/api/members", Some(&back_cookie), None).await).await;
    assert!(
        member_row(&after_switch, roster::OPERATOR)["lastSignedInAt"].is_string(),
        "{after_switch}"
    );
    assert!(
        member_row(&after_switch, roster::REVIEWER)["lastSignedInAt"].is_string(),
        "reviewer entered via example role switch should have lastSignedInAt: {after_switch}"
    );
    assert!(
        member_row(&after_switch, roster::TESTER)["lastSignedInAt"].is_null(),
        "unvisited tester should still have null lastSignedInAt: {after_switch}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn example_controls_evidence_items_and_freshness_tell_one_story() {
    let (pool, _turn) = shared_example_pool().await;
    let documents = tempfile::tempdir().unwrap();
    let mut state = state(&pool, true);
    state.evidence_store = Some(
        crate::evidence_store::EvidenceStore::create(documents.path().join("evidence")).unwrap(),
    );
    content::seed(&state).await.unwrap();
    let app = crate::app(state, Path::new("unused"));
    let operator = operator(&app).await;

    let control_for_entry = |entry: &str| {
        let pool = pool.clone();
        let entry = entry.to_owned();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT control_id::text FROM control_adoption_entries
                 WHERE workspace_id = $1 AND library_entry_id = $2 AND control_id IS NOT NULL",
            )
            .bind(WORKSPACE)
            .bind(entry)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let access_review = control_for_entry("access-review").await;
    let change_approval = control_for_entry("change-approval").await;

    // Access review control has a pinned document linked to its primary evidence item:
    // both the control's freshness and the evidence item report current, and Prowler has no scope.
    let access_revisions = get(
        &app,
        &operator,
        &format!("/api/controls/{access_review}/revisions"),
    )
    .await;
    let access_ctrl = &items(&access_revisions, "revisions")[0];
    assert_eq!(
        access_ctrl["freshness"]["state"], "current",
        "{access_ctrl}"
    );
    let access_items = get(
        &app,
        &operator,
        &format!("/api/controls/{access_review}/evidence-items"),
    )
    .await;
    let primary_access = items(&access_items, "items")
        .iter()
        .find(|row| row["libraryItemId"] == "access-review/access-review-records")
        .unwrap();
    assert_eq!(primary_access["state"], "current", "{primary_access}");
    assert_eq!(primary_access["documentCount"], 1);
    let access_prowler = get(
        &app,
        &operator,
        &format!("/api/controls/{access_review}/prowler-findings"),
    )
    .await;
    assert_eq!(
        access_prowler["catalogRuleIds"],
        json!([]),
        "{access_prowler}"
    );

    // Change approval control has linked GitHub checks covering its automated evidence item:
    // both the control's freshness and the automated item report current, and Prowler has no scope.
    let change_items = get(
        &app,
        &operator,
        &format!("/api/controls/{change_approval}/evidence-items"),
    )
    .await;
    let primary_change = items(&change_items, "items")
        .iter()
        .find(|row| row["libraryItemId"] == "change-approval/change-approval-check")
        .unwrap();
    assert_eq!(primary_change["state"], "current", "{primary_change}");
    assert_eq!(primary_change["checkCount"], 3);
    assert!(primary_change["latestCheck"]["checkId"].is_string());
    let change_prowler = get(
        &app,
        &operator,
        &format!("/api/controls/{change_approval}/prowler-findings"),
    )
    .await;
    assert_eq!(
        change_prowler["catalogRuleIds"],
        json!([]),
        "{change_prowler}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_public_example_shows_everything_and_refuses_every_change() {
    let (pool, _turn) = shared_example_pool().await;
    let mut public = state(&pool, true);
    public.access.read_only = true;
    let app = crate::app(public, Path::new("unused"));

    let roster_response = json_body(send(&app, "GET", ROSTER_PATH, None, None).await).await;
    assert_eq!(roster_response["readOnly"], true);
    let private_roster = json_body(
        send(
            &crate::app(state(&pool, true), Path::new("unused")),
            "GET",
            ROSTER_PATH,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(private_roster["readOnly"], false);

    // Every role can still be entered, and reads the pages the private example shows.
    let cookie = operator(&app).await;
    get(&app, &cookie, "/api/framework-packs").await;

    let members_before = workspace_count(&pool, "workspace_members").await;
    let (status, refused) = member_call(
        &app,
        &cookie,
        "/api/members",
        member_write(
            roster::OPERATOR,
            json!({ "newMemberId": "visitor", "displayName": "Visitor", "role": "operator" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refused["error"], "example_read_only");
    assert_eq!(
        workspace_count(&pool, "workspace_members").await,
        members_before
    );

    // A refused change is refused before sign-in too, and access codes cannot be used.
    let anonymous = send(
        &app,
        "POST",
        "/api/session",
        None,
        Some(json!({ "code": "x" })),
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(anonymous).await["error"], "example_read_only");

    // The role switch and sign-out still work.
    let switched = switch_to(&app, Some(&cookie), roster::REVIEWER).await;
    assert_eq!(switched.status(), StatusCode::NO_CONTENT);
    let reviewer = session_cookie(&switched);
    assert_eq!(
        send(
            &app,
            "DELETE",
            "/api/session",
            Some(&reviewer),
            Some(json!({}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
}
