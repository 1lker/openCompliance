use std::{collections::BTreeSet, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::seed_demo;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn sign_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = access::issue_code(pool, workspace, member, role, check)
        .await
        .unwrap();
    let response = app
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
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn matches_checks(app: &Router, cookie: Option<&str>) -> Value {
    let (status, legacy) = get(app, "/api/checks", cookie).await;
    assert_eq!(status, StatusCode::OK, "{legacy}");
    let (status, summary) = get(app, "/api/overview", cookie).await;
    assert_eq!(status, StatusCode::OK, "{summary}");

    let checks = legacy["checks"].as_array().unwrap();
    let repositories: BTreeSet<_> = checks
        .iter()
        .map(|check| check["repository"].as_str().unwrap())
        .collect();
    let count = |status: &str| {
        checks
            .iter()
            .filter(|check| check["status"] == status)
            .count()
    };
    let recent = checks
        .iter()
        .take(5)
        .map(|check| {
            json!({
                "id":check["id"], "title":check["title"], "repository":check["repository"],
                "checkedAt":check["checkedAt"], "status":check["status"],
            })
        })
        .collect::<Vec<_>>();
    let mut expected = json!({
        "total":checks.len(), "passed":count("passed"), "failed":count("failed"),
        "insufficientEvidence":count("insufficient_evidence"), "repositoryCount":repositories.len(), "tenantCount":0,
        "latestCheckedAt":checks.first().map(|check| &check["checkedAt"]), "recentChecks":recent,
    });
    if let Some(access) = legacy.get("access") {
        expected["access"] = access.clone();
    }
    assert_eq!(summary, expected);
    summary
}

fn recent_ids(summary: &Value) -> Vec<&str> {
    summary["recentChecks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overview_matches_full_authorized_checks_and_recent_order_for_each_role() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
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
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         SELECT $1, id, id, 'Private fixture', repository, checked_at::timestamptz, status::check_status, 'Fixture'
         FROM (VALUES
            ('recent-b', 'fixture/API', '2026-01-08T00:00:00.123456Z', 'insufficient_evidence'),
            ('recent-a', 'fixture/api', '2026-01-08T00:00:00.123456Z', 'failed'),
            ('third', 'fixture/api', '2026-01-07T00:00:00Z', 'passed'),
            ('fourth', 'fixture/api', '2026-01-06T00:00:00Z', 'failed'),
            ('fifth', 'fixture/api', '2026-01-05T00:00:00Z', 'insufficient_evidence'),
            ('older', 'fixture/mobile', '2026-01-04T00:00:00Z', 'passed'),
            ('oldest', 'fixture/api', '2026-01-03T00:00:00Z', 'failed')
         ) AS data(id, repository, checked_at, status)
         UNION ALL
         SELECT $2, id, 'Foreign check', 'Foreign fixture', 'foreign/private', '2027-01-01', 'passed', 'Fixture'
         FROM (VALUES ('recent-a'), ('foreign-only')) AS foreign_data(id)",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, 'private-fact', 'recent-a', 'Private observation', 'Only in evidence', '2026-01-07', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let reviewer = sign_in(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("recent-b"),
    )
    .await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let ungranted = sign_in(&app, &pool, &workspace, "ungranted", Role::Reviewer, None).await;
    sqlx::query("INSERT INTO review_grants (workspace_id, member_id, check_id) VALUES ($1, 'auditor', 'older')")
        .bind(&workspace).execute(&pool).await.unwrap();

    for path in ["/api/checks", "/api/overview"] {
        assert_eq!(
            get(&app, path, None).await,
            (
                StatusCode::UNAUTHORIZED,
                json!({"error":"sign_in_required"})
            )
        );
    }
    let owned = matches_checks(&app, Some(&operator)).await;
    assert_eq!(owned["total"], 7);
    assert_eq!(owned["passed"], 2);
    assert_eq!(owned["failed"], 3);
    assert_eq!(owned["insufficientEvidence"], 2);
    assert_eq!(owned["repositoryCount"], 3);
    assert_eq!(owned["latestCheckedAt"], "2026-01-08T00:00:00.123456Z");
    assert_eq!(
        recent_ids(&owned),
        ["recent-a", "recent-b", "third", "fourth", "fifth"]
    );
    assert_eq!(
        get(&app, "/api/checks", Some(&operator)).await.1["checks"][0]["observations"][0]["id"],
        "private-fact"
    );

    let scoped = matches_checks(&app, Some(&reviewer)).await;
    assert_eq!(scoped["total"], 2);
    assert_eq!(scoped["repositoryCount"], 2);
    assert_eq!(scoped["access"]["memberId"], "auditor");
    assert_eq!(recent_ids(&scoped), ["recent-b", "older"]);
    let other = matches_checks(&app, Some(&foreign)).await;
    assert_eq!(other["total"], 2);
    assert_eq!(other["recentChecks"][1]["title"], "Foreign check");
    assert_eq!(recent_ids(&other), ["foreign-only", "recent-a"]);
    for cookie in [&tester, &ungranted] {
        let empty = matches_checks(&app, Some(cookie)).await;
        assert_eq!(empty["total"], 0);
        assert!(empty["latestCheckedAt"].is_null());
        assert!(recent_ids(&empty).is_empty());
    }

    sqlx::query("DELETE FROM review_grants WHERE workspace_id = $1 AND member_id = 'auditor' AND check_id = 'recent-b'")
        .bind(&workspace).execute(&pool).await.unwrap();
    let narrowed = matches_checks(&app, Some(&reviewer)).await;
    assert_eq!(narrowed["total"], 1);
    assert_eq!(narrowed["latestCheckedAt"], "2026-01-04T00:00:00Z");
    assert_eq!(recent_ids(&narrowed), ["older"]);
    access::revoke(&pool, &workspace, "auditor").await.unwrap();
    assert_eq!(
        get(&app, "/api/overview", Some(&reviewer)).await.0,
        StatusCode::UNAUTHORIZED
    );

    seed_demo(&pool).await.unwrap();
    let demo = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    let demo_summary = matches_checks(&demo, None).await;
    assert_eq!(demo_summary["total"], 3);
    assert!(demo_summary.get("access").is_none());
    assert_eq!(
        recent_ids(&demo_summary),
        ["demo-change-104", "demo-change-63", "demo-change-28"]
    );
    assert_eq!(
        get(&demo, "/api/overview", Some(&operator)).await,
        (StatusCode::OK, demo_summary)
    );
}

fn summary_ids(page: &Value) -> Vec<&str> {
    page["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect()
}

fn next_summary_page(cursor: &Value) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("limit", "2")
        .append_pair("afterCheckedAt", cursor["checkedAt"].as_str().unwrap())
        .append_pair("afterId", cursor["id"].as_str().unwrap())
        .finish();
    format!("/api/check-summaries?{query}")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_pages_and_deep_links_use_current_grants_and_exact_cursor_order() {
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
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         SELECT $1, id, id, 'Private fixture', 'fixture/evidence', checked_at::timestamptz, 'passed'::check_status, 'Fixture'
         FROM (VALUES
            ('tie-b', '2026-01-03T00:00:00.123456Z'),
            ('tie-c', '2026-01-03T00:00:00.123456Z'),
            ('tie-a', '2026-01-03T00:00:00.123456Z'),
            ('microsecond-older', '2026-01-03T00:00:00.123455Z'),
            ('deep', '2026-01-02T00:00:00Z'),
            ('tail', '2026-01-01T00:00:00Z'),
            ('earliest', '2025-12-31T00:00:00Z')
         ) AS fixture(id, checked_at)
         UNION ALL
         SELECT $2, id, 'Foreign check', 'Foreign fixture', 'foreign/private', '2027-01-01', 'failed', 'Fixture'
         FROM (VALUES ('tie-a'), ('foreign-only')) AS other(id)",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES
           ($1, 'tie-second', 'deep', 'Fact', 'Second tie', '2026-01-02T00:00:00.123456Z', 'Fixture'),
           ($1, 'tie-first', 'deep', 'Fact', 'First tie', '2026-01-02T00:00:00.123456Z', 'Fixture'),
           ($1, 'earlier-observation', 'deep', 'Fact', 'Earlier', '2026-01-02T00:00:00.123455Z', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let reviewer = sign_in(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("tie-a"),
    )
    .await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    sqlx::query(
        "INSERT INTO review_grants (workspace_id, member_id, check_id)
         VALUES ($1, 'auditor', 'tie-c'), ($1, 'auditor', 'deep'), ($1, 'auditor', 'tail')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let first_page = "/api/check-summaries?limit=2";
    let deep_path = "/api/checks/deep";
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for path in [first_page, deep_path] {
        assert_eq!(
            get(&app, path, None).await,
            (
                StatusCode::UNAUTHORIZED,
                json!({"error":"sign_in_required"})
            )
        );
    }
    let (status, first) = get(&app, first_page, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(summary_ids(&first), ["tie-a", "tie-b"]);
    assert_eq!(
        first["nextCursor"],
        json!({"checkedAt":"2026-01-03T00:00:00.123456Z","id":"tie-b"})
    );
    assert_eq!(
        first["checks"][0],
        json!({
            "id":"tie-a","title":"tie-a","repository":"fixture/evidence",
            "checkedAt":"2026-01-03T00:00:00.123456Z","status":"passed"
        })
    );
    let (status, second) = get(
        &app,
        &next_summary_page(&first["nextCursor"]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(summary_ids(&second), ["tie-c", "microsecond-older"]);
    assert_eq!(
        second["nextCursor"]["checkedAt"],
        "2026-01-03T00:00:00.123455Z"
    );
    let (status, third) = get(
        &app,
        &next_summary_page(&second["nextCursor"]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{third}");
    assert_eq!(summary_ids(&third), ["deep", "tail"]);
    let (status, last) = get(
        &app,
        &next_summary_page(&third["nextCursor"]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(summary_ids(&last), ["earliest"]);
    assert!(last["nextCursor"].is_null());
    for suffix in [
        "limit=0",
        "limit=101",
        "afterId=tie-a",
        "afterCheckedAt=2026-01-03T00:00:00Z",
        "afterId=tie-a&afterCheckedAt=2026-01-03T00:00:00.1234561Z",
    ] {
        assert_eq!(
            get(
                &app,
                &format!("/api/check-summaries?{suffix}"),
                Some(&operator)
            )
            .await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }

    let (status, detail) = get(&app, deep_path, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["access"], first["access"]);
    let (_, full) = get(&app, "/api/checks", Some(&operator)).await;
    assert_eq!(detail["check"], full["checks"][4]);
    let observation_ids: Vec<_> = detail["check"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|observation| observation["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        observation_ids,
        ["earlier-observation", "tie-first", "tie-second"]
    );
    assert_eq!(
        get(&app, "/api/checks/tie-a", Some(&foreign)).await.1["check"]["title"],
        "Foreign check"
    );
    for path in [
        "/api/checks/foreign-only",
        "/api/checks/missing",
        "/api/checks/%00",
    ] {
        assert_eq!(get(&app, path, Some(&operator)).await, hidden);
    }
    assert_eq!(get(&app, deep_path, Some(&tester)).await, hidden);
    let (_, tester_page) = get(&app, first_page, Some(&tester)).await;
    assert!(summary_ids(&tester_page).is_empty());
    assert!(tester_page["nextCursor"].is_null());
    assert_eq!(tester_page["access"]["role"], "tester");

    let (status, before) = get(&app, first_page, Some(&reviewer)).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(summary_ids(&before), ["tie-a", "tie-c"]);
    assert_eq!(
        get(&app, deep_path, Some(&reviewer)).await.1["check"],
        detail["check"]
    );
    assert_eq!(
        get(&app, "/api/checks/tie-b", Some(&reviewer)).await,
        hidden
    );
    sqlx::query("DELETE FROM review_grants WHERE workspace_id = $1 AND member_id = 'auditor' AND check_id IN ('tie-a', 'deep')")
        .bind(&workspace).execute(&pool).await.unwrap();
    let (_, narrowed) = get(
        &app,
        &next_summary_page(&before["nextCursor"]),
        Some(&reviewer),
    )
    .await;
    assert_eq!(narrowed["access"], before["access"]);
    assert_eq!(summary_ids(&narrowed), ["tail"]);
    let (_, restarted) = get(&app, first_page, Some(&reviewer)).await;
    assert_eq!(summary_ids(&restarted), ["tie-c", "tail"]);
    assert_eq!(get(&app, deep_path, Some(&reviewer)).await, hidden);

    seed_demo(&pool).await.unwrap();
    let demo = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    let (status, public) = get(&demo, "/api/check-summaries", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{public}");
    assert_eq!(
        summary_ids(&public),
        ["demo-change-104", "demo-change-63", "demo-change-28"]
    );
    assert!(public.get("access").is_none());
    assert_eq!(get(&demo, deep_path, Some(&operator)).await, hidden);
    let (status, public_check) = get(&demo, "/api/checks/demo-change-104", None).await;
    assert_eq!(status, StatusCode::OK, "{public_check}");
    assert_eq!(public_check["check"]["id"], "demo-change-104");
    assert!(public_check.get("access").is_none());
}
