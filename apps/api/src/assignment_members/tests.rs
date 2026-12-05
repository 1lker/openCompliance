use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::access::AccessPolicy;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, check)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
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

async fn get(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = to_bytes(response.into_body(), 32 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn path(
    workspace: &str,
    member: &str,
    role: &str,
    prefix: Option<&str>,
    after: Option<&str>,
) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("workspaceId", workspace)
        .append_pair("memberId", member)
        .append_pair("role", role);
    if let Some(prefix) = prefix {
        query.append_pair("prefix", prefix);
    }
    if let Some(after) = after {
        query.append_pair("after", after);
    }
    format!("/api/workspace/members?{}", query.finish())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn assignment_member_pages_require_current_operator_workspace_and_exact_role() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(
        &pool,
        &app,
        &workspace,
        "owner-primary",
        Role::Operator,
        None,
    )
    .await;
    let foreign = sign_in(
        &pool,
        &app,
        &other_workspace,
        "owner-primary",
        Role::Operator,
        None,
    )
    .await;
    let tester = sign_in(
        &pool,
        &app,
        &workspace,
        "tester-visible",
        Role::Tester,
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'reviewable','Fixture','Synthetic','fixture/assignment','2026-01-01','passed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(
        &pool,
        &app,
        &workspace,
        "reviewer-granted",
        Role::Reviewer,
        Some("reviewable"),
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id,member_id,role)
         SELECT $1, 'auditor_' || lpad(n::text, 2, '0'), 'reviewer'::workspace_role
         FROM generate_series(0, 32) n
         UNION ALL SELECT $1, 'auditor-nearby', 'reviewer'
         UNION ALL SELECT $1, 'owner-secondary', 'operator'
         UNION ALL SELECT $2, 'auditor_02', 'reviewer'
         UNION ALL SELECT $2, 'auditor_foreign', 'reviewer'",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();

    let first_path = path(
        &workspace,
        "owner-primary",
        "reviewer",
        Some("auditor_"),
        None,
    );
    let unauthenticated = (
        StatusCode::UNAUTHORIZED,
        json!({"error":"sign_in_required"}),
    );
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        get(&app, "/api/workspace/members?role=invalid", None).await,
        unauthenticated
    );
    assert_eq!(
        get(&app, "/api/checks/reviewable", Some(&reviewer)).await.0,
        StatusCode::OK
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, member) in [(&reviewer, "reviewer-granted"), (&tester, "tester-visible")] {
        let denied = path(&workspace, member, "reviewer", None, None);
        assert_eq!(get(&app, &denied, Some(cookie)).await, wrong_role);
    }
    assert_eq!(get(&app, &first_path, Some(&foreign)).await, hidden);
    assert_eq!(
        get(
            &app,
            &path(&workspace, "owner-secondary", "reviewer", None, None),
            Some(&operator)
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    assert_eq!(
        get(
            &app,
            &path(&workspace, "owner-primary", "reviewer", Some("\u{7}"), None),
            Some(&operator)
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );

    let (status, first) = get(&app, &first_path, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        first,
        json!({
            "access":serde_json::to_value(crate::access::Member::new(&workspace, "owner-primary", Role::Operator, &crate::capabilities::UNCHANGED_INTERNAL_MEMBER)).unwrap(),
            "memberIds":(0..30).map(|n| format!("auditor_{n:02}")).collect::<Vec<_>>(),
            "members":(0..30)
                .map(|n| json!({"memberId":format!("auditor_{n:02}"),"displayName":"","role":"reviewer","contactEmail":null}))
                .collect::<Vec<_>>(),
            "nextAfter":"auditor_29",
        })
    );
    // The picker shows display names and finds people by the start of their name, and only by
    // names recorded in this workspace.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'auditor-nearby', 'Zoe Arden'), ($2, 'auditor_foreign', 'Foreign Auditor'),
                ($2, 'auditor_02', 'Zoe Elsewhere')",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, named) = get(
        &app,
        &path(&workspace, "owner-primary", "reviewer", Some("zoe "), None),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{named}");
    assert_eq!(
        named["members"],
        json!([{"memberId":"auditor-nearby","displayName":"Zoe Arden","role":"reviewer","contactEmail":null}])
    );
    // Two members who share a name are told apart by the contact email each recorded in this workspace.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, 'auditor_03', 'Alex Rivera', 'alex.rivera@northwind.example'),
                ($1, 'auditor_04', 'Alex Rivera', 'arivera@halden.example'),
                ($2, 'auditor_03', 'Alex Rivera', 'foreign@elsewhere.example')",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, same_name) = get(
        &app,
        &path(&workspace, "owner-primary", "reviewer", Some("alex"), None),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{same_name}");
    assert_eq!(
        same_name["members"],
        json!([
            {"memberId":"auditor_03","displayName":"Alex Rivera","role":"reviewer","contactEmail":"alex.rivera@northwind.example"},
            {"memberId":"auditor_04","displayName":"Alex Rivera","role":"reviewer","contactEmail":"arivera@halden.example"},
        ])
    );
    let (_, foreign_name) = get(
        &app,
        &path(
            &workspace,
            "owner-primary",
            "reviewer",
            Some("foreign"),
            None,
        ),
        Some(&operator),
    )
    .await;
    assert_eq!(foreign_name["members"], json!([]));
    crate::members::codes::revoke(&pool, &workspace, "auditor_29")
        .await
        .unwrap();
    let after = first["nextAfter"].as_str().unwrap();
    let continuation = path(
        &workspace,
        "owner-primary",
        "reviewer",
        Some("auditor_"),
        Some(after),
    );
    let (status, second) = get(&app, &continuation, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["access"], first["access"]);
    assert_eq!(
        second["memberIds"],
        json!(["auditor_30", "auditor_31", "auditor_32"])
    );
    assert!(second["nextAfter"].is_null());
    for (role, expected) in [
        ("tester", json!(["tester-visible"])),
        ("operator", json!(["owner-primary", "owner-secondary"])),
    ] {
        let (_, page) = get(
            &app,
            &path(&workspace, "owner-primary", role, None, None),
            Some(&operator),
        )
        .await;
        assert_eq!(page["memberIds"], expected);
    }
    let other_path = path(&other_workspace, "owner-primary", "reviewer", None, None);
    let (status, other) = get(&app, &other_path, Some(&foreign)).await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert_eq!(other["memberIds"], json!(["auditor_02", "auditor_foreign"]));

    let public = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(get(&public, &first_path, Some(&operator)).await, hidden);
    crate::members::codes::revoke(&pool, &workspace, "owner-primary")
        .await
        .unwrap();
    assert_eq!(
        get(&app, &first_path, Some(&operator)).await,
        unauthenticated
    );
}
