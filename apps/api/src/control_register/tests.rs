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
const CONTROLS: &str = "/api/controls";

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = access::issue_code(pool, workspace, member, role, None)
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

async fn call(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = if body.is_some() {
        Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
    } else {
        Request::get(path)
    };
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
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
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 32 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_definitions_preserve_scope_current_owner_and_idempotent_requests() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "accountable", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let _ = sign_in(
        &pool,
        &app,
        &foreign_workspace,
        "foreign-owner",
        Role::Operator,
    )
    .await;
    let body = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"definition-1",
        "title":"Change approval","objective":"Require independent approval before release.",
        "scope":"Production releases","ownerMemberId":"accountable","applicability":"excluded",
        "applicabilityRationale":"The system has no production release path.",
        "nextReviewOn":"2027-03-01"
    });
    let unauthorized = (
        StatusCode::UNAUTHORIZED,
        json!({"error":"sign_in_required"}),
    );
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(call(&app, CONTROLS, None, None).await, unauthorized);
    for cookie in [&reviewer, &tester] {
        assert_eq!(call(&app, CONTROLS, Some(cookie), None).await, hidden);
        assert_eq!(
            call(&app, CONTROLS, Some(cookie), Some(body.clone())).await,
            hidden
        );
    }
    assert_eq!(
        call(&app, CONTROLS, Some(&foreign), Some(body.clone())).await,
        hidden
    );
    let mut stale = body.clone();
    stale["memberId"] = json!("accountable");
    assert_eq!(
        call(&app, CONTROLS, Some(&operator), Some(stale)).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let foreign_origin = Request::post(CONTROLS)
        .header(header::ORIGIN, "http://127.0.0.1:3009")
        .header(header::COOKIE, &operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    for owner in ["foreign-owner", "reviewer", "missing-owner"] {
        let mut wrong_owner = body.clone();
        wrong_owner["ownerMemberId"] = json!(owner);
        assert_eq!(
            call(&app, CONTROLS, Some(&operator), Some(wrong_owner)).await,
            hidden
        );
    }
    let mut missing = body.clone();
    missing["applicabilityRationale"] = json!("  ");
    assert_eq!(
        call(&app, CONTROLS, Some(&operator), Some(missing)).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"exclusion_rationale_required"})
        )
    );
    let mut no_review_date = body.clone();
    no_review_date
        .as_object_mut()
        .unwrap()
        .remove("nextReviewOn");
    assert_eq!(
        call(&app, CONTROLS, Some(&operator), Some(no_review_date)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );

    let mut padded = body.clone();
    padded["title"] = json!("  Change approval  ");
    let (left, right) = tokio::join!(
        call(&app, CONTROLS, Some(&operator), Some(body.clone())),
        call(&app, CONTROLS, Some(&operator), Some(padded)),
    );
    let (created, replayed) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.1);
    assert_eq!(replayed, (StatusCode::OK, created.1.clone()));
    let control = &created.1["control"];
    assert_eq!(control["title"], "Change approval");
    assert_eq!(control["ownerMemberId"], "accountable");
    assert_eq!(control["ownerActive"], true);
    assert_eq!(control["applicability"], "excluded");
    assert_eq!(
        control["applicabilityRationale"],
        body["applicabilityRationale"]
    );
    assert_eq!(control["nextReviewOn"], "2027-03-01");
    assert_eq!(control["createdByMemberId"], "operator");
    assert!(control.get("outcome").is_none() && control.get("status").is_none());

    let mut changed = body.clone();
    changed["scope"] = json!("Development releases");
    assert_eq!(
        call(&app, CONTROLS, Some(&operator), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let (status, page) = call(&app, CONTROLS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["controls"], json!([control]));
    assert_eq!(page["access"], created.1["access"]);
    assert!(page["nextBefore"].is_null());

    let (status, foreign_page) = call(&app, CONTROLS, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_page}");
    assert_eq!(foreign_page["controls"], json!([]));
    let mut separate = body.clone();
    separate["workspaceId"] = json!(foreign_workspace);
    separate["ownerMemberId"] = json!("foreign-owner");
    separate["applicability"] = json!("applicable");
    separate
        .as_object_mut()
        .unwrap()
        .remove("applicabilityRationale");
    let (status, other) = call(&app, CONTROLS, Some(&foreign), Some(separate)).await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    assert_ne!(other["control"]["id"], control["id"]);
    assert_eq!(other["control"]["applicability"], "applicable");

    let first_id = control["id"].as_str().unwrap();
    sqlx::query(
        "INSERT INTO program_controls
         (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
          created_by_member_id,request_id)
         SELECT $1,'Fixture ' || n,'Fixture objective','Fixture scope','operator',
                'applicable','2027-03-01','operator','fixture-' || n
         FROM generate_series(1,30) n",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (_, first) = call(&app, CONTROLS, Some(&operator), None).await;
    assert_eq!(first["controls"].as_array().unwrap().len(), 30);
    let before = first["nextBefore"].as_str().unwrap();
    let path = format!("{CONTROLS}?before={before}");
    let (_, last) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(last["controls"][0]["id"], first_id);
    assert_eq!(last["controls"].as_array().unwrap().len(), 1);
    assert!(last["nextBefore"].is_null());

    access::revoke(&pool, &workspace, "accountable")
        .await
        .unwrap();
    let (_, retired) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(retired["controls"][0]["ownerMemberId"], "accountable");
    assert_eq!(retired["controls"][0]["ownerActive"], false);
    assert_eq!(
        call(&app, CONTROLS, Some(&operator), Some(body.clone())).await,
        (
            StatusCode::OK,
            json!({"access":created.1["access"],"control":retired["controls"][0]})
        ),
    );
    let mut new_request = body;
    new_request["requestId"] = json!("inactive-owner");
    assert_eq!(
        call(&app, CONTROLS, Some(&operator), Some(new_request)).await,
        hidden
    );

    let demo = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(call(&demo, CONTROLS, Some(&operator), None).await, hidden);
}
