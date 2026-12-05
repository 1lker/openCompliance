use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const FINDINGS: &str = "/api/external-findings";
const ENGAGEMENTS: &str = "/api/audit-engagements";

async fn get(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sign_in(app: &Router, pool: &PgPool, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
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

async fn insert_finding(pool: &PgPool, workspace: &str, id: &str) {
    sqlx::query(
        "INSERT INTO external_findings
             (workspace_id, id, created_by_member_id, request_id, title, scope,
              tester_member_id, remediation_owner_member_id)
         VALUES ($1, $2, 'operator', $2, 'Finding', 'Scope', 'tester', 'owner')",
    )
    .bind(workspace)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_engagement(pool: &PgPool, workspace: &str, id: &str) {
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 'Engagement', DATE '2026-01-01', DATE '2026-02-01', 'reviewer',
                 'operator', $2, decode(repeat('00', 32), 'hex'))",
    )
    .bind(workspace)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

fn ids(page: &Value, key: &str) -> Vec<String> {
    page[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn after_cursor_passes_ids_through_and_refuses_nul() {
    let query = |after: Option<&str>| {
        Ok(Query(AfterQuery {
            after: after.map(str::to_owned),
        }))
    };
    assert!(matches!(after_cursor(query(None)), Ok(None)));
    assert!(matches!(
        after_cursor(query(Some("0a1b-2c"))),
        Ok(Some(after)) if after == "0a1b-2c"
    ));
    let Err((status, body)) = after_cursor(query(Some("a\0b"))) else {
        panic!("a cursor with a NUL byte must be refused");
    };
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body.0.error, "invalid_request");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn id_cursor_list_routes_answer_a_bad_cursor_with_400_and_page_with_a_valid_one() {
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
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator).await;
    let foreign = sign_in(&app, &pool, &other_workspace, "operator", Role::Operator).await;
    for id in ["a-1", "a-2"] {
        insert_finding(&pool, &workspace, id).await;
        insert_engagement(&pool, &workspace, id).await;
    }
    insert_finding(&pool, &other_workspace, "z-foreign").await;
    insert_engagement(&pool, &other_workspace, "z-foreign").await;

    for (path, key) in [(FINDINGS, "findings"), (ENGAGEMENTS, "engagements")] {
        let bad = json!({"error": "invalid_request"});
        for cursor in ["%00", "a%00b"] {
            assert_eq!(
                get(&app, &format!("{path}?after={cursor}"), &operator).await,
                (StatusCode::BAD_REQUEST, bad.clone()),
                "{path} after={cursor}"
            );
        }
        assert_eq!(
            get(&app, &format!("{path}?after=a-1&after=a-2"), &operator)
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{path} repeated cursor"
        );

        let (status, first) = get(&app, path, &operator).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ids(&first, key), ["a-1", "a-2"]);
        assert!(first["nextAfter"].is_null());

        let (status, next) = get(&app, &format!("{path}?after=a-1"), &operator).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ids(&next, key), ["a-2"]);

        // A cursor is only a position in this workspace's own list: a record ID
        // from another workspace, or text that matches nothing, never exposes
        // foreign rows and never fails.
        for cursor in ["z-foreign", "no-such-record", "A-1"] {
            let (status, page) = get(&app, &format!("{path}?after={cursor}"), &operator).await;
            assert_eq!(status, StatusCode::OK, "{path} after={cursor}");
            assert!(
                ids(&page, key).iter().all(|id| id != "z-foreign"),
                "{path} after={cursor}"
            );
        }
        let (_, foreign_page) = get(&app, path, &foreign).await;
        assert_eq!(ids(&foreign_page, key), ["z-foreign"]);
        let (status, after_own) = get(&app, &format!("{path}?after=a-1"), &foreign).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ids(&after_own, key), ["z-foreign"]);
    }
}
