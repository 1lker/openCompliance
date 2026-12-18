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
const WEBSITE_EVENT: &str = "workspace_website_changed";
const LOGO_EVENT: &str = "workspace_logo_changed";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRsynthetic";
const JPEG: &[u8] = b"\xff\xd8\xff\xe0\0\x10JFIFsynthetic";

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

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
    body: Option<(&str, Vec<u8>)>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some((content_type, bytes)) => {
            request = request.header(header::CONTENT_TYPE, content_type);
            Body::from(bytes)
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, content_type, bytes.to_vec())
}

async fn json_call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = call(
        app,
        method,
        path,
        cookie,
        body.map(|value| ("application/json", value.to_string().into_bytes())),
    )
    .await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn set_website(app: &Router, cookie: Option<&str>, website: Value) -> (StatusCode, Value) {
    json_call(
        app,
        "PUT",
        "/api/workspace/website",
        cookie,
        Some(json!({ "website": website })),
    )
    .await
}

async fn read_website(app: &Router, cookie: Option<&str>, website: &str) -> (StatusCode, Value) {
    json_call(
        app,
        "POST",
        "/api/workspace/website-profile",
        cookie,
        Some(json!({ "website": website })),
    )
    .await
}

async fn upload_logo(app: &Router, cookie: Option<&str>, bytes: &[u8]) -> (StatusCode, Value) {
    let (status, _, body) = call(
        app,
        "PUT",
        "/api/workspace/logo",
        cookie,
        Some(("application/octet-stream", bytes.to_vec())),
    )
    .await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn recorded(pool: &PgPool, workspace: &str, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2")
        .bind(workspace)
        .bind(kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn admin(pool: &PgPool, app: &Router, workspace: &str) -> String {
    sign_in(
        pool,
        app,
        workspace,
        "admin",
        Role::Operator,
        &[],
        Some((Some("Priya Shah"), None)),
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_member_reads_the_brand_and_only_administrators_change_it() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let admin = admin(&pool, &app, &workspace).await;
    assert_eq!(
        set_website(&app, Some(&admin), json!("https://northwind.example"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(upload_logo(&app, Some(&admin), PNG).await.0, StatusCode::OK);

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
    for cookie in [&contributor, &reviewer, &participant] {
        let (status, brand) =
            json_call(&app, "GET", "/api/workspace/brand", Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{brand}");
        assert_eq!(brand["website"], "https://northwind.example");
        let (status, _, bytes) = call(&app, "GET", "/api/workspace/logo", Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, PNG);

        let (status, refused) =
            set_website(&app, Some(cookie), json!("https://other.example")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(refused["error"], "role_not_allowed");
        let (status, refused) = upload_logo(&app, Some(cookie), JPEG).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        let (status, _) =
            json_call(&app, "DELETE", "/api/workspace/logo", Some(cookie), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, refused) = read_website(&app, Some(cookie), "https://other.example").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    }
    // Reading a website for suggestions never leaves for an address that is not public: a
    // loopback, private or cloud metadata address is refused before any connection, and an
    // address that is not https is no website at all.
    for address in [
        "https://127.0.0.1",
        "https://localhost",
        "https://10.0.0.5",
        "https://192.168.1.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]",
    ] {
        let (status, read) = read_website(&app, Some(&admin), address).await;
        assert_eq!(status, StatusCode::OK, "{address}: {read}");
        assert_eq!(
            read,
            json!({ "profile": null, "problem": "refused" }),
            "{address}"
        );
    }
    for address in [
        "http://northwind.example",
        "https://user@northwind.example",
        "",
    ] {
        let (status, _) = read_website(&app, Some(&admin), address).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address}");
    }
    assert_eq!(
        read_website(&app, None, "https://northwind.example")
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        json_call(&app, "GET", "/api/workspace/brand", None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/api/workspace/logo", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(recorded(&pool, &workspace, WEBSITE_EVENT).await, 1);
    assert_eq!(recorded(&pool, &workspace, LOGO_EVENT).await, 1);
}
