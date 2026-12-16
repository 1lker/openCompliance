use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const EVENT: &str = "workspace_name_changed";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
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

/// A member of `workspace` holding `role`, with the profile `profile` gives them, signed in.
async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
    profile: Option<(Option<&str>, Option<&str>)>,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("DELETE FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member)
        .execute(pool)
        .await
        .unwrap();
    if let Some((display_name, contact_email)) = profile {
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(workspace)
        .bind(member)
        .bind(display_name)
        .bind(contact_email)
        .execute(pool)
        .await
        .unwrap();
    }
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

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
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

async fn session(app: &Router, cookie: &str) -> Value {
    let (status, body) = call(app, "GET", "/api/session", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    body
}

async fn rename(app: &Router, cookie: Option<&str>, name: &str) -> (StatusCode, Value) {
    call(
        app,
        "PUT",
        "/api/workspace/name",
        cookie,
        Some(json!({ "displayName": name })),
    )
    .await
}

async fn stored_name(pool: &PgPool, workspace: &str) -> Option<String> {
    sqlx::query_scalar("SELECT display_name FROM workspaces WHERE id = $1")
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn recorded(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2")
        .bind(workspace)
        .bind(EVENT)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_session_names_the_member_and_the_workspace() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[],
        Some((Some("Priya Shah"), Some("priya@northwind.example"))),
    )
    .await;
    let by_email = sign_in(
        &pool,
        &app,
        &workspace,
        "by-email",
        Role::Operator,
        &[],
        Some((None, Some("sam@northwind.example"))),
    )
    .await;
    let nameless = sign_in(
        &pool,
        &app,
        &workspace,
        "nameless",
        Role::Reviewer,
        &[],
        None,
    )
    .await;

    // The member's own name comes with the session, whatever the workspace.
    let before = session(&app, &admin).await;
    assert_eq!(before["displayName"], "Priya Shah");
    assert_eq!(before["workspaceId"], workspace.as_str());
    assert!(before.get("workspaceName").is_none(), "{before}");
    // A member with no display name is named by their contact email, as the Members screen names them.
    assert_eq!(
        session(&app, &by_email).await["displayName"],
        "sam@northwind.example"
    );
    // A member with neither is left without a name: the screens read "Name not set".
    assert!(session(&app, &nameless).await.get("displayName").is_none());

    let (status, saved) = rename(&app, Some(&admin), "Northwind Compliance").await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["displayName"], "Northwind Compliance");
    assert_eq!(saved["access"]["workspaceName"], "Northwind Compliance");
    assert_eq!(saved["access"]["displayName"], "Priya Shah");

    // Every member of the workspace reads it, whatever their role.
    for cookie in [&admin, &by_email, &nameless] {
        assert_eq!(
            session(&app, cookie).await["workspaceName"],
            "Northwind Compliance"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_names_the_workspace_and_each_change_is_recorded_once() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[],
        Some((Some("Priya Shah"), None)),
    )
    .await;
    assert_eq!(stored_name(&pool, &workspace).await, None);

    let (status, saved) = rename(&app, Some(&admin), "  Northwind Compliance  ").await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["displayName"], "Northwind Compliance");
    assert_eq!(
        stored_name(&pool, &workspace).await.as_deref(),
        Some("Northwind Compliance")
    );
    assert_eq!(recorded(&pool, &workspace).await, 1);

    // Saving the same name again changes nothing and records nothing.
    let (status, _) = rename(&app, Some(&admin), "Northwind Compliance").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorded(&pool, &workspace).await, 1);

    let (status, _) = rename(&app, Some(&admin), "Northwind Risk").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorded(&pool, &workspace).await, 2);
    assert_eq!(
        stored_name(&pool, &workspace).await.as_deref(),
        Some("Northwind Risk")
    );

    // A name is one line of 1 to 160 characters, and the request cannot name another workspace.
    let too_long = "n".repeat(161);
    for body in [
        json!({ "displayName": "" }),
        json!({ "displayName": "   " }),
        json!({ "displayName": too_long }),
        json!({ "displayName": "Two\nlines" }),
        json!({ "displayName": null }),
        json!({}),
        json!({ "displayName": "Other", "workspaceId": "another-workspace" }),
    ] {
        let (status, refused) = call(
            &app,
            "PUT",
            "/api/workspace/name",
            Some(&admin),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {refused}");
    }
    let longest = "n".repeat(160);
    let (status, _) = rename(&app, Some(&admin), &longest).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        stored_name(&pool, &workspace).await.as_deref(),
        Some(longest.as_str())
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_administrators_change_the_workspace_name_and_default_language() {
    const OWN: &str = "/api/me/language";
    const DEFAULT: &str = "/api/workspace/language";
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[],
        Some((Some("Priya Shah"), None)),
    )
    .await;
    let (status, _) = rename(&app, Some(&admin), "Northwind Compliance").await;
    assert_eq!(status, StatusCode::OK);

    let contributor = sign_in(
        &pool,
        &app,
        &workspace,
        "contributor",
        Role::Operator,
        &[Preset::Contributor],
        None,
    )
    .await;
    let reviewer = sign_in(
        &pool,
        &app,
        &workspace,
        "reviewer",
        Role::Reviewer,
        &[],
        None,
    )
    .await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester, &[], None).await;
    let participant = sign_in(
        &pool,
        &app,
        &workspace,
        "participant",
        Role::Participant,
        &[],
        None,
    )
    .await;
    let language = |member: &str, code: &str| {
        Some(json!({"workspaceId": workspace, "memberId": member, "language": code}))
    };
    let (status, saved) = call(&app, "PUT", DEFAULT, Some(&admin), language("admin", "tr")).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    for (id, cookie) in [
        ("contributor", &contributor),
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, refused) = rename(&app, Some(cookie), "Renamed by someone else").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(refused["error"], "role_not_allowed");

        let (status, refused) = call(&app, "PUT", DEFAULT, Some(cookie), language(id, "en")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(refused["error"], "role_not_allowed");
    }
    // A member may change only their own account, even if the body names an administrator.
    let (status, refused) = call(&app, "PUT", OWN, Some(&reviewer), language("admin", "en")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "session_binding_mismatch");
    let (status, saved) = call(
        &app,
        "PUT",
        OWN,
        Some(&reviewer),
        language("reviewer", "en"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    for (cookie, expected) in [(&reviewer, "en"), (&admin, "auto")] {
        let (status, saved) = call(&app, "GET", "/api/language-settings", Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["language"], expected);
        assert_eq!(saved["workspaceDefault"], "tr");
    }
    let (status, _) = rename(&app, None, "Renamed by no one").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    assert_eq!(
        stored_name(&pool, &workspace).await.as_deref(),
        Some("Northwind Compliance")
    );
    assert_eq!(recorded(&pool, &workspace).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_name_stays_in_the_workspace_that_set_it() {
    let pool = database().await;
    let app = app(&pool);
    let first = access::random_token().unwrap();
    let second = access::random_token().unwrap();
    let first_admin = sign_in(&pool, &app, &first, "admin", Role::Operator, &[], None).await;
    let second_admin = sign_in(&pool, &app, &second, "admin", Role::Operator, &[], None).await;

    let (status, _) = rename(&app, Some(&first_admin), "Northwind Compliance").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stored_name(&pool, &second).await, None);
    assert!(
        session(&app, &second_admin)
            .await
            .get("workspaceName")
            .is_none()
    );

    // Two workspaces may carry the same name: it names, it does not identify.
    let (status, _) = rename(&app, Some(&second_admin), "Northwind Compliance").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorded(&pool, &first).await, 1);
    assert_eq!(recorded(&pool, &second).await, 1);
    assert_eq!(
        session(&app, &first_admin).await["workspaceId"],
        first.as_str()
    );
}
