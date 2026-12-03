use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{store, types::NewMember, types::SignInSetup};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn database() -> PgPool {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    pool
}

fn app(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn redeem(app: &Router, code: &str) -> String {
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

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = access::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    redeem(app, &code).await
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN);
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn binding(workspace: &str, actor: &str) -> Value {
    json!({ "workspaceId": workspace, "memberId": actor })
}

fn add_body(workspace: &str, actor: &str, member: &str, role: &str) -> Value {
    json!({
        "workspaceId": workspace, "memberId": actor, "newMemberId": member,
        "displayName": format!("Person {member}"), "contactEmail": "person@example.test", "role": role,
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operators_add_change_reissue_and_deactivate_members_from_the_app() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;

    let (status, added) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "ana", "participant")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["member"]["role"], "participant");
    assert_eq!(added["member"]["displayName"], "Person ana");
    let code = added["accessCode"]["code"].as_str().unwrap().to_owned();
    assert!(added["accessCode"]["expiresAt"].is_string());
    let participant = redeem(&app, &code).await;

    let (status, reviewer_added) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "rex", "reviewer")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reviewer = redeem(&app, reviewer_added["accessCode"]["code"].as_str().unwrap()).await;

    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "ana", "tester")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    for invalid in [
        json!({"workspaceId": workspace, "memberId": "owner", "newMemberId": "Bad ID", "displayName": "X", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "newMemberId": "ok", "displayName": " ", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "newMemberId": "ok", "displayName": "x".repeat(161), "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "newMemberId": "ok", "displayName": "X", "contactEmail": "no-at-sign", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "newMemberId": "ok", "displayName": "X", "role": "tester", "oidcSubject": "sub"}),
    ] {
        assert_eq!(
            call(&app, "POST", "/api/members", &operator, Some(invalid))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    // Tester becomes operator in place, with no revoke.
    let tester = sign_in(&pool, &app, &workspace, "tess", Role::Tester).await;
    let (status, changed) = call(
        &app,
        "POST",
        "/api/members/tess/role",
        &operator,
        Some(json!({"workspaceId": workspace, "memberId": "owner", "role": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["member"]["role"], "operator");
    assert_eq!(
        call(&app, "GET", "/api/session", &tester, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (actor, previous, role): (Option<String>, Option<Role>, Option<Role>) = sqlx::query_as(
        "SELECT actor_member_id, previous_role, role FROM access_events
         WHERE workspace_id = $1 AND member_id = 'tess' AND kind = 'member_role_changed'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(actor.as_deref(), Some("owner"));
    assert!(previous == Some(Role::Tester) && role == Some(Role::Operator));

    // Reissue replaces the earlier code.
    let (status, reissued) = call(
        &app,
        "POST",
        "/api/members/rex/access-code",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(
        reissued["accessCode"]["code"],
        reviewer_added["accessCode"]["code"]
    );

    // Deactivation ends the session at once and keeps attribution.
    let (status, deactivated) = call(
        &app,
        "POST",
        "/api/members/rex/deactivate",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deactivated}");
    assert!(deactivated["member"]["role"].is_null());
    assert!(deactivated["member"]["deactivatedAt"].is_string());
    assert_eq!(deactivated["member"]["displayName"], "Person rex");
    assert_eq!(
        call(&app, "GET", "/api/session", &reviewer, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let attributed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = 'rex' AND kind = 'signed_in'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(attributed, 1);

    // The directory lists both active and deactivated members; no code is ever listed.
    let (status, directory) = call(&app, "GET", "/api/members", &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<&str> = directory["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["memberId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["ana", "owner", "rex", "tess"]);
    assert!(!directory.to_string().contains(&code));
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind IN ('member_added', 'access_issued', 'member_role_changed', 'access_revoked') AND actor_member_id = 'owner'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 7);

    // The last operator cannot be demoted or removed once tess is gone.
    let (status, _) = call(
        &app,
        "POST",
        "/api/members/tess/deactivate",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (path, body) in [
        (
            "/api/members/owner/role",
            json!({"workspaceId": workspace, "memberId": "owner", "role": "tester"}),
        ),
        (
            "/api/members/owner/deactivate",
            binding(&workspace, "owner"),
        ),
    ] {
        assert_eq!(
            call(&app, "POST", path, &operator, Some(body)).await,
            (StatusCode::CONFLICT, json!({"error": "last_operator"}))
        );
    }

    // Other roles get 403 with no member data; other workspaces are unreachable.
    let other_workspace = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let tester = sign_in(&pool, &app, &workspace, "tina", Role::Tester).await;
    let reviewer = sign_in(&pool, &app, &workspace, "rita", Role::Reviewer).await;
    for cookie in [&participant, &tester, &reviewer] {
        for (method, path, body) in [
            ("GET", "/api/members", None),
            (
                "POST",
                "/api/members",
                Some(add_body(&workspace, "ana", "eve", "operator")),
            ),
            (
                "POST",
                "/api/members/ana/role",
                Some(json!({"workspaceId": workspace, "memberId": "ana", "role": "operator"})),
            ),
            (
                "POST",
                "/api/members/ana/access-code",
                Some(binding(&workspace, "ana")),
            ),
            (
                "POST",
                "/api/members/owner/deactivate",
                Some(binding(&workspace, "ana")),
            ),
        ] {
            assert_eq!(
                call(&app, method, path, cookie, body).await,
                (StatusCode::FORBIDDEN, json!({"error": "operator_required"})),
                "{path}"
            );
        }
    }
    let (_, foreign_directory) = call(&app, "GET", "/api/members", &foreign, None).await;
    assert_eq!(foreign_directory["members"].as_array().unwrap().len(), 1);
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/members/ana/deactivate",
            &foreign,
            Some(binding(&other_workspace, "owner"))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/members/ana/deactivate",
            &foreign,
            Some(binding(&workspace, "owner"))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "GET", "/api/session", &participant, None)
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_demotions_keep_one_operator() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let first = sign_in(&pool, &app, &workspace, "first", Role::Operator).await;
    let second = sign_in(&pool, &app, &workspace, "second", Role::Operator).await;
    let demote_second = call(
        &app,
        "POST",
        "/api/members/second/role",
        &first,
        Some(json!({"workspaceId": workspace, "memberId": "first", "role": "tester"})),
    );
    let demote_first = call(
        &app,
        "POST",
        "/api/members/first/deactivate",
        &second,
        Some(binding(&workspace, "second")),
    );
    let (a, b) = tokio::join!(demote_second, demote_first);
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert!(statuses.contains(&StatusCode::OK), "{a:?} {b:?}");
    let operators: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_members WHERE workspace_id = $1 AND role = 'operator'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(operators, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn identity_mode_adds_a_member_with_a_linked_identity() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    access::issue_code(&pool, &workspace, "owner", Role::Operator, None)
        .await
        .unwrap();
    let issuer = "https://issuer.example.test";
    let mut tx = pool.begin().await.unwrap();
    let input = NewMember {
        workspace_id: workspace.clone(),
        member_id: "ida".into(),
        display_name: "Ida".into(),
        contact_email: None,
        role: Role::Reviewer,
    };
    let code = store::add(
        &mut tx,
        &input,
        "owner",
        SignInSetup::Identity {
            issuer,
            subject: "subject-1",
        },
    )
    .await
    .unwrap();
    assert!(code.is_none());
    tx.commit().await.unwrap();
    let linked: String = sqlx::query_scalar(
        "SELECT member_id FROM oidc_identities WHERE workspace_id = $1 AND issuer = $2 AND subject = 'subject-1'",
    )
    .bind(&workspace)
    .bind(issuer)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked, "ida");
    let mut tx = pool.begin().await.unwrap();
    let duplicate = NewMember {
        member_id: "other".into(),
        ..input
    };
    assert!(
        store::add(
            &mut tx,
            &duplicate,
            "owner",
            SignInSetup::Identity {
                issuer,
                subject: "subject-1"
            }
        )
        .await
        .is_err()
    );
}
