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
    let code = crate::members::codes::issue_code(pool, workspace, member, role, check)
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

/// Every authorized summary, read page by page the way the web client does.
async fn all_summaries(app: &Router, cookie: Option<&str>) -> Value {
    let mut path = "/api/check-summaries?limit=2".to_owned();
    let mut checks = Vec::new();
    let mut access = Value::Null;
    loop {
        let (status, page) = get(app, &path, cookie).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        if access.is_null() {
            access = page["access"].clone();
        }
        checks.extend(page["checks"].as_array().unwrap().iter().cloned());
        if page["nextCursor"].is_null() {
            break;
        }
        path = next_summary_page(&page["nextCursor"]);
    }
    let mut paged = json!({ "checks": checks });
    if !access.is_null() {
        paged["access"] = access;
    }
    paged
}

async fn matches_checks(app: &Router, cookie: Option<&str>) -> Value {
    let legacy = all_summaries(app, cookie).await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    for path in ["/api/check-summaries", "/api/overview"] {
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
        get(&app, "/api/checks/recent-a", Some(&operator)).await.1["check"]["observations"][0]["id"],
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
    crate::members::codes::revoke(&pool, &workspace, "auditor")
        .await
        .unwrap();
    assert_eq!(
        get(&app, "/api/overview", Some(&reviewer)).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Two tied runs share a subject. Retention removes the winning record
    // without advancing its webhook head. Both reads must recover the other run.
    sqlx::query(
        "WITH runs AS (
             INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, id, id, 'Fixture', 'fixture/api', '2026-02-01', status::check_status, 'Fixture'
             FROM (VALUES ('run-a', 'failed'), ('run-b', 'passed')) AS data(id, status)
             RETURNING workspace_id, id
         )
         INSERT INTO connector_check_records (workspace_id, check_id, provider, rule_id,
             rule_version, target_id, target_name, coverage, coverage_reasons, record)
         SELECT workspace_id, id, 'github', 'fixture', '1', 'target', 'Target', 'complete', '{}', '{}'
         FROM runs",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    for (winner, passed) in [("run-b", 3), ("run-a", 2)] {
        if winner == "run-a" {
            sqlx::query("DELETE FROM connector_check_records WHERE workspace_id = $1 AND check_id = 'run-b'")
                .bind(&workspace).execute(&pool).await.unwrap();
            sqlx::query(
                "UPDATE checks SET tombstoned_at = now() WHERE workspace_id = $1 AND id = 'run-b'",
            )
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        }
        let current = get(&app, "/api/check-summaries?current=true", Some(&operator))
            .await
            .1;
        let totals = get(&app, "/api/overview", Some(&operator)).await.1;
        assert_eq!(current["checks"][0]["id"], winner);
        assert_eq!(current["checks"].as_array().unwrap().len(), 8);
        assert_eq!(totals["total"], current["checks"].as_array().unwrap().len());
        assert_eq!(totals["passed"], passed);
    }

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
        ["demo-change-720", "demo-change-712", "demo-change-532"]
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    assert_eq!(detail["check"]["id"], "deep");
    assert_eq!(detail["check"]["title"], "deep");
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
        ["demo-change-720", "demo-change-712", "demo-change-532"]
    );
    assert!(public.get("access").is_none());
    assert_eq!(get(&demo, deep_path, Some(&operator)).await, hidden);
    let (status, public_check) = get(&demo, "/api/checks/demo-change-720", None).await;
    assert_eq!(status, StatusCode::OK, "{public_check}");
    assert_eq!(public_check["check"]["id"], "demo-change-720");
    assert!(public_check.get("access").is_none());
}

async fn seed_many(pool: &PgPool, workspace: &str, count: i32) {
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         SELECT $1, 'bulk-' || lpad(n::text, 4, '0'), 'Bulk check ' || n,
                'Private fixture', 'fixture/' || CASE WHEN n % 2 = 0 THEN 'Payments-API' ELSE 'mobile' END,
                '2026-02-01T00:00:00Z'::timestamptz - make_interval(mins => n), 'passed'::check_status, 'Fixture'
         FROM generate_series(1, $2) AS n",
    )
    .bind(workspace)
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_list_is_bounded_by_the_page_size_and_has_no_unbounded_route() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    seed_many(&pool, &workspace, 150).await;

    let (status, first) = get(&app, "/api/check-summaries", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        summary_ids(&first).len(),
        usize::from(super::DEFAULT_PAGE_SIZE)
    );
    assert_eq!(summary_ids(&first)[0], "bulk-0001");
    assert!(first["nextCursor"]["id"].is_string());

    let (status, widest) = get(
        &app,
        &format!("/api/check-summaries?limit={}", super::MAX_PAGE_SIZE),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{widest}");
    assert_eq!(
        summary_ids(&widest).len(),
        usize::from(super::MAX_PAGE_SIZE)
    );
    assert!(widest["nextCursor"].is_object());

    let mut seen = BTreeSet::new();
    let mut page = first;
    loop {
        for id in summary_ids(&page) {
            assert!(seen.insert(id.to_owned()), "{id} was served twice");
        }
        if page["nextCursor"].is_null() {
            break;
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "afterCheckedAt",
                page["nextCursor"]["checkedAt"].as_str().unwrap(),
            )
            .append_pair("afterId", page["nextCursor"]["id"].as_str().unwrap())
            .finish();
        page = get(
            &app,
            &format!("/api/check-summaries?{query}"),
            Some(&operator),
        )
        .await
        .1;
    }
    assert_eq!(seen.len(), 150);

    for path in ["/api/checks", "/api/checks?limit=1"] {
        assert_eq!(
            get(&app, path, Some(&operator)).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_search_pages_within_the_scope_and_ignores_case() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    seed_many(&pool, &workspace, 40).await;
    sign_in(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let reviewer = sign_in(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("bulk-0004"),
    )
    .await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'bulk-0004', 'Bulk check 4', 'Foreign fixture', 'fixture/Payments-API', '2027-01-01', 'failed', 'Fixture'),
                ($1, 'other-owner', 'Other workspace payments', 'Foreign fixture', 'other/payments-api', '2027-01-01', 'failed', 'Fixture')",
    )
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();

    let search = |text: &str, extra: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("search", text)
            .finish();
        format!("/api/check-summaries?{query}{extra}")
    };
    let (status, mobile) = get(&app, &search("MOBILE", "&limit=100"), Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{mobile}");
    assert_eq!(summary_ids(&mobile).len(), 20);
    assert!(mobile["nextCursor"].is_null());

    let (_, first) = get(&app, &search("payments-api", "&limit=5"), Some(&operator)).await;
    assert_eq!(
        summary_ids(&first),
        [
            "bulk-0002",
            "bulk-0004",
            "bulk-0006",
            "bulk-0008",
            "bulk-0010"
        ]
    );
    let cursor = &first["nextCursor"];
    let (_, second) = get(
        &app,
        &search(
            "payments-api",
            &format!(
                "&limit=5&afterCheckedAt={}&afterId={}",
                url::form_urlencoded::byte_serialize(
                    cursor["checkedAt"].as_str().unwrap().as_bytes()
                )
                .collect::<String>(),
                cursor["id"].as_str().unwrap()
            ),
        ),
        Some(&operator),
    )
    .await;
    assert_eq!(
        summary_ids(&second),
        [
            "bulk-0012",
            "bulk-0014",
            "bulk-0016",
            "bulk-0018",
            "bulk-0020"
        ]
    );

    let (_, by_title) = get(&app, &search("check 17", ""), Some(&operator)).await;
    assert_eq!(summary_ids(&by_title), ["bulk-0017"]);
    let (_, none) = get(&app, &search("%", ""), Some(&operator)).await;
    assert!(summary_ids(&none).is_empty());
    let (_, padded) = get(&app, &search("  MOBILE\t", "&limit=100"), Some(&operator)).await;
    assert_eq!(summary_ids(&padded), summary_ids(&mobile));
    let (_, blank) = get(&app, &search("  ", ""), Some(&operator)).await;
    assert_eq!(
        summary_ids(&blank).len(),
        usize::from(super::DEFAULT_PAGE_SIZE)
    );
    assert_eq!(
        get(&app, &search("bad\0text", ""), Some(&operator)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );

    let (_, scoped) = get(&app, &search("bulk", ""), Some(&reviewer)).await;
    assert_eq!(summary_ids(&scoped), ["bulk-0004"]);
    let (_, hidden) = get(&app, &search("mobile", ""), Some(&reviewer)).await;
    assert!(summary_ids(&hidden).is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_picker_finds_one_of_a_thousand_checks_by_title_or_identifier_and_filters_by_result() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    seed_many(&pool, &workspace, 1000).await;
    sqlx::query(
        "UPDATE checks SET status = CASE WHEN id IN ('bulk-0640', 'bulk-0641') THEN 'failed'::check_status
                                         ELSE 'insufficient_evidence'::check_status END
         WHERE workspace_id = $1 AND id IN ('bulk-0640', 'bulk-0641', 'bulk-0642')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sign_in(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    seed_many(&pool, &foreign_workspace, 1).await;
    sqlx::query("UPDATE checks SET status = 'failed' WHERE workspace_id = $1")
        .bind(&foreign_workspace)
        .execute(&pool)
        .await
        .unwrap();
    let reviewer = sign_in(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("bulk-0641"),
    )
    .await;
    let read = |query: &[(&str, &str)]| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(query)
            .finish();
        format!("/api/check-summaries?{query}")
    };

    // Opening the picker reads one bounded page, never the thousand.
    let (status, first) = get(&app, &read(&[]), Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        summary_ids(&first).len(),
        usize::from(super::DEFAULT_PAGE_SIZE)
    );
    assert!(first["nextCursor"].is_object());

    let (_, by_identifier) = get(&app, &read(&[("search", "BULK-0777")]), Some(&operator)).await;
    assert_eq!(summary_ids(&by_identifier), ["bulk-0777"]);
    let (_, by_title) = get(
        &app,
        &read(&[("search", "bulk check 777")]),
        Some(&operator),
    )
    .await;
    assert_eq!(summary_ids(&by_title), ["bulk-0777"]);

    let (_, failed) = get(&app, &read(&[("result", "failed")]), Some(&operator)).await;
    assert_eq!(summary_ids(&failed), ["bulk-0640", "bulk-0641"]);
    let (_, attention) = get(
        &app,
        &read(&[
            ("result", "failed,insufficient_evidence"),
            ("search", "bulk-064"),
        ]),
        Some(&operator),
    )
    .await;
    assert_eq!(
        summary_ids(&attention),
        ["bulk-0640", "bulk-0641", "bulk-0642"]
    );
    let (_, passed) = get(
        &app,
        &read(&[("result", "passed"), ("search", "bulk-064")]),
        Some(&operator),
    )
    .await;
    assert_eq!(
        summary_ids(&passed),
        [
            "bulk-0643",
            "bulk-0644",
            "bulk-0645",
            "bulk-0646",
            "bulk-0647",
            "bulk-0648",
            "bulk-0649"
        ]
    );
    for bad in ["", "failed,", "Failed", "unknown"] {
        assert_eq!(
            get(&app, &read(&[("result", bad)]), Some(&operator)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "{bad:?}"
        );
    }

    // A picker never lists a check the caller cannot read.
    let (_, scoped) = get(&app, &read(&[("result", "failed")]), Some(&reviewer)).await;
    assert_eq!(summary_ids(&scoped), ["bulk-0641"]);
    let (_, hidden) = get(&app, &read(&[("search", "bulk-0640")]), Some(&reviewer)).await;
    assert!(summary_ids(&hidden).is_empty());
}

async fn evidence_read_events(pool: &PgPool, workspace: &str, member: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = $2 AND kind = 'evidence_read'",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_first_unfiltered_page_and_an_opened_check_record_evidence_viewed() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    seed_many(&pool, &workspace, 60).await;
    assert_eq!(evidence_read_events(&pool, &workspace, "operator").await, 0);

    let (status, first) = get(&app, "/api/check-summaries", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(evidence_read_events(&pool, &workspace, "operator").await, 1);

    let cursor = &first["nextCursor"];
    let paged = format!(
        "/api/check-summaries?afterCheckedAt={}&afterId={}",
        url::form_urlencoded::byte_serialize(cursor["checkedAt"].as_str().unwrap().as_bytes())
            .collect::<String>(),
        cursor["id"].as_str().unwrap()
    );
    for path in [
        paged.as_str(),
        "/api/check-summaries?search=mobile",
        "/api/check-summaries?limit=7&search=%20payments%20",
    ] {
        let (status, body) = get(&app, path, Some(&operator)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, blank) = get(&app, "/api/check-summaries?search=%20%20", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{blank}");
    assert_eq!(
        evidence_read_events(&pool, &workspace, "operator").await,
        2,
        "a blank search is the unfiltered list; a cursor page and a search leave no event"
    );

    let (status, _) = get(&app, "/api/checks/bulk-0001", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(evidence_read_events(&pool, &workspace, "operator").await, 3);
}

#[allow(clippy::too_many_arguments)]
async fn insert_engagement(
    pool: &PgPool,
    workspace: &str,
    request_id: &str,
    title: &str,
    assurance_type: &str,
    as_of_on: Option<chrono::NaiveDate>,
    period_from: chrono::NaiveDate,
    period_until: chrono::NaiveDate,
    access_starts_on: Option<chrono::NaiveDate>,
    access_ends_on: Option<chrono::NaiveDate>,
    released: bool,
    completed: bool,
    revoked: bool,
) -> String {
    sqlx::query_scalar(
        "INSERT INTO audit_engagements
             (workspace_id, title, assurance_type, as_of_on, period_from, period_until,
              access_starts_on, access_ends_on, created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id, completed_at, completed_by_member_id,
              revoked_at, revoked_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'operator', $9, decode(repeat('a', 64), 'hex'),
                 CASE WHEN $10 THEN statement_timestamp() END,
                 CASE WHEN $10 THEN 'operator' END,
                 CASE WHEN $11 THEN statement_timestamp() END,
                 CASE WHEN $11 THEN 'operator' END,
                 CASE WHEN $12 THEN statement_timestamp() END,
                 CASE WHEN $12 THEN 'operator' END)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(assurance_type)
    .bind(as_of_on)
    .bind(period_from)
    .bind(period_until)
    .bind(access_starts_on)
    .bind(access_ends_on)
    .bind(request_id)
    .bind(released)
    .bind(completed)
    .bind(revoked)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overview_returns_nearest_open_audit_milestone_and_ignores_closed_or_revoked_engagements() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let control_owner = sign_in(&app, &pool, &workspace, "owner-only", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("owner-only")
    .bind(&[crate::capabilities::Preset::ControlOwner][..])
    .execute(&pool)
    .await
    .unwrap();
    let invited_reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let uninvited_reviewer = sign_in(
        &app,
        &pool,
        &workspace,
        "other-auditor",
        Role::Reviewer,
        None,
    )
    .await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let _foreign_operator = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;

    let today: chrono::NaiveDate = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&pool)
        .await
        .unwrap();
    let day = |offset: i64| today + chrono::Duration::days(offset);
    let open_ended = chrono::NaiveDate::from_ymd_opt(9999, 12, 31).unwrap();

    // 1. With no open engagements, nextAuditMilestone is omitted.
    let (status, empty) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert!(empty.get("nextAuditMilestone").is_none(), "{empty}");

    // 2. Foreign workspace, completed, revoked, past-only, and open-ended sentinel (9999-12-31)
    // engagements are all ignored.
    insert_engagement(
        &pool,
        &other_workspace,
        "foreign-open",
        "Foreign workspace audit",
        "unspecified",
        None,
        day(-10),
        day(2),
        Some(day(-1)),
        Some(day(5)),
        true,
        false,
        false,
    )
    .await;
    insert_engagement(
        &pool,
        &workspace,
        "completed-near",
        "Completed SOC 2",
        "unspecified",
        None,
        day(-10),
        day(3),
        Some(day(-1)),
        Some(day(6)),
        true,
        true,
        false,
    )
    .await;
    insert_engagement(
        &pool,
        &workspace,
        "revoked-near",
        "Revoked SOC 2",
        "unspecified",
        None,
        day(-10),
        day(4),
        Some(day(-1)),
        Some(day(7)),
        true,
        false,
        true,
    )
    .await;
    insert_engagement(
        &pool,
        &workspace,
        "open-ended-past",
        "Example past period with open access",
        "unspecified",
        None,
        day(-60),
        day(-30),
        Some(day(-60)),
        Some(open_ended),
        true,
        false,
        false,
    )
    .await;

    let (status, ignored) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{ignored}");
    assert!(ignored.get("nextAuditMilestone").is_none(), "{ignored}");

    // 3. Open engagement with a future operating period reports period_starts.
    let far_id = insert_engagement(
        &pool,
        &workspace,
        "far-period",
        "2027 SOC 2 Type 2",
        "soc2_type2",
        None,
        day(20),
        day(90),
        Some(day(95)),
        Some(day(120)),
        false,
        false,
        false,
    )
    .await;
    let (_, body) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(
        body["nextAuditMilestone"],
        json!({
            "engagementId": far_id,
            "engagementTitle": "2027 SOC 2 Type 2",
            "kind": "period_starts",
            "date": day(20).to_string(),
        })
    );

    // 4. Nearer active-fieldwork engagement (past period, upcoming access_ends) wins for both
    // operator and invited reviewer; control_owner, uninvited_reviewer, and tester get none.
    let fieldwork_id = insert_engagement(
        &pool,
        &workspace,
        "active-fieldwork",
        "Q4 SOC 2 review",
        "soc2_type2",
        None,
        day(-60),
        day(-5),
        Some(day(-2)),
        Some(day(12)),
        true,
        false,
        false,
    )
    .await;
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers (workspace_id, engagement_id, member_id)
         VALUES ($1, $2, 'auditor')",
    )
    .bind(&workspace)
    .bind(&fieldwork_id)
    .execute(&pool)
    .await
    .unwrap();

    let expected_fieldwork = json!({
        "engagementId": fieldwork_id,
        "engagementTitle": "Q4 SOC 2 review",
        "kind": "access_ends",
        "date": day(12).to_string(),
    });
    let (_, op_fieldwork) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(op_fieldwork["nextAuditMilestone"], expected_fieldwork);
    let (_, rev_fieldwork) = get(&app, "/api/overview", Some(&invited_reviewer)).await;
    assert_eq!(rev_fieldwork["nextAuditMilestone"], expected_fieldwork);
    for hidden_cookie in [&control_owner, &uninvited_reviewer, &tester] {
        let (status, hidden) = get(&app, "/api/overview", Some(hidden_cookie)).await;
        assert_eq!(status, StatusCode::OK, "{hidden}");
        assert!(hidden.get("nextAuditMilestone").is_none(), "{hidden}");
    }

    // 5. Point-in-time draft engagement nearer than fieldwork wins for operator (as_of) while
    // staying hidden from the reviewer, who keeps their invited active engagement.
    let pit_id = insert_engagement(
        &pool,
        &workspace,
        "pit-draft",
        "SOC 2 Type 1 readiness",
        "soc2_type1",
        Some(day(7)),
        day(7),
        day(8),
        Some(day(9)),
        Some(day(30)),
        false,
        false,
        false,
    )
    .await;
    let (_, op_pit) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(
        op_pit["nextAuditMilestone"],
        json!({
            "engagementId": pit_id,
            "engagementTitle": "SOC 2 Type 1 readiness",
            "kind": "as_of",
            "date": day(7).to_string(),
        })
    );
    let (_, rev_still_fieldwork) = get(&app, "/api/overview", Some(&invited_reviewer)).await;
    assert_eq!(
        rev_still_fieldwork["nextAuditMilestone"],
        expected_fieldwork
    );

    // 6. Completing pit_id shifts operator to an in-progress operating period's period_ends, then
    // to access_starts, and finally back to absent once all open engagements are closed/revoked.
    sqlx::query(
        "UPDATE audit_engagements
         SET completed_at = statement_timestamp(), completed_by_member_id = 'operator'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&pit_id)
    .execute(&pool)
    .await
    .unwrap();

    let period_ends_id = insert_engagement(
        &pool,
        &workspace,
        "in-progress-period",
        "ISO 27001 surveillance",
        "iso27001_surveillance",
        None,
        day(-10),
        day(10),
        Some(day(15)),
        Some(day(40)),
        true,
        false,
        false,
    )
    .await;
    let (_, op_period_ends) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(
        op_period_ends["nextAuditMilestone"],
        json!({
            "engagementId": period_ends_id,
            "engagementTitle": "ISO 27001 surveillance",
            "kind": "period_ends",
            "date": day(10).to_string(),
        })
    );

    let access_starts_id = insert_engagement(
        &pool,
        &workspace,
        "scheduled-access",
        "GDPR annual review",
        "gdpr_review",
        None,
        day(-30),
        day(-1),
        Some(day(8)),
        Some(day(25)),
        true,
        false,
        false,
    )
    .await;
    let (_, op_access_starts) = get(&app, "/api/overview", Some(&operator)).await;
    assert_eq!(
        op_access_starts["nextAuditMilestone"],
        json!({
            "engagementId": access_starts_id,
            "engagementTitle": "GDPR annual review",
            "kind": "access_starts",
            "date": day(8).to_string(),
        })
    );

    let open_ids = [
        far_id.as_str(),
        fieldwork_id.as_str(),
        period_ends_id.as_str(),
        access_starts_id.as_str(),
    ];
    sqlx::query(
        "UPDATE audit_engagements
         SET completed_at = statement_timestamp(), completed_by_member_id = 'operator'
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&workspace)
    .bind(&open_ids[..])
    .execute(&pool)
    .await
    .unwrap();
    let (_, cleared) = get(&app, "/api/overview", Some(&operator)).await;
    assert!(cleared.get("nextAuditMilestone").is_none(), "{cleared}");

    // 7. Public demo mode never returns a milestone.
    seed_demo(&pool).await.unwrap();
    let demo = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    let (status, demo_overview) = get(&demo, "/api/overview", None).await;
    assert_eq!(status, StatusCode::OK, "{demo_overview}");
    assert!(
        demo_overview.get("nextAuditMilestone").is_none(),
        "{demo_overview}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_summaries_filter_by_search_provider_and_repository_within_workspace_scope() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let _foreign_operator = sign_in(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;

    // Seed more than one default page of filler checks so every filtered match below proves
    // server-side filtering over the entire workspace rather than page-1 client filtering.
    seed_many(&pool, &workspace, 35).await;

    let insert_connector_check = |ws: String,
                                  id: &'static str,
                                  title: &'static str,
                                  repository: &'static str,
                                  checked_at: &'static str,
                                  status: &'static str,
                                  provider: &'static str,
                                  rule_id: &'static str,
                                  target_name: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO checks
                     (workspace_id, id, title, description, repository, checked_at, status, rule)
                 VALUES ($1, $2, $3, 'Synthetic fixture', $4, $5::timestamptz, $6::check_status, 'Fixture')",
            )
            .bind(&ws)
            .bind(id)
            .bind(title)
            .bind(repository)
            .bind(checked_at)
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO connector_check_records
                     (workspace_id, check_id, provider, rule_id, rule_version, target_id,
                      target_name, coverage, coverage_reasons, record)
                 VALUES ($1, $2, $3, $4, '1', $5, $6, 'complete', '{}'::text[], '{}'::jsonb)",
            )
            .bind(&ws)
            .bind(id)
            .bind(provider)
            .bind(rule_id)
            .bind(format!("target-{id}"))
            .bind(target_name)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // Place the target checks older than seed_many (2026-12-01..), so all of them sit past page 1.
    insert_connector_check(
        workspace.clone(),
        "chk-gh-payments",
        "Change approval on payments",
        "Northwind/Payments-API",
        "2026-10-01T10:04:00Z",
        "failed",
        "github",
        "github.change-approval",
        "Northwind/Payments-API",
    )
    .await;
    insert_connector_check(
        workspace.clone(),
        "chk-gh-payments-v2",
        "Branch protection on payments v2",
        "northwind/payments-api-v2",
        "2026-10-01T10:03:00Z",
        "passed",
        "github",
        "github.branch-protection",
        "northwind/payments-api-v2",
    )
    .await;
    insert_connector_check(
        workspace.clone(),
        "chk-aws-s3",
        "Block public S3 buckets",
        "prod-aws-111",
        "2026-10-01T10:02:00Z",
        "failed",
        "aws",
        "aws.s3-public-access",
        "AWS Production Account",
    )
    .await;
    insert_connector_check(
        workspace.clone(),
        "chk-gws-2sv",
        "Enforce 2-Step Verification",
        "Google Workspace C01abc",
        "2026-10-01T10:01:00Z",
        "insufficient_evidence",
        "google_workspace",
        "google-workspace.2sv-enforced",
        "Workspace Tenant C01abc",
    )
    .await;
    // A check in the same repository with no connector record (for example pre-contract/self-reported).
    sqlx::query(
        "INSERT INTO checks
             (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-no-provider', 'Legacy release sign-off', 'Synthetic',
                 'northwind/payments-api', '2026-10-01T10:00:00Z'::timestamptz, 'passed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Foreign workspace mirrors the exact same provider, rule_id, target_name and repository.
    insert_connector_check(
        foreign_workspace.clone(),
        "foreign-aws-s3",
        "Block public S3 buckets",
        "Northwind/Payments-API",
        "2026-12-10T10:00:00Z",
        "failed",
        "aws",
        "aws.s3-public-access",
        "AWS Production Account",
    )
    .await;

    let insert_self_reported_check =
        |ws: String,
         check_id: &'static str,
         title: &'static str,
         repository: &'static str,
         checked_at: &'static str,
         status: &'static str,
         rule_id: &'static str,
         rule_title: &'static str,
         request_key: &'static str| {
            let pool = pool.clone();
            async move {
                let token_public_id = access::random_token().unwrap()[..16].to_owned();
                let token_id: i64 = sqlx::query_scalar(
                "INSERT INTO api_tokens
                     (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id,
                      created_at, expires_at, request_id)
                 VALUES ($1, $2, decode(repeat('ab', 32), 'hex'), 'ci-reporter',
                         ARRAY['push_results']::text[], 'operator',
                         '2026-01-01T00:00:00Z'::timestamptz, '2099-01-01T00:00:00Z'::timestamptz, $3)
                 RETURNING id",
            )
            .bind(&ws)
            .bind(&token_public_id)
            .bind(request_key)
            .fetch_one(&pool)
            .await
            .unwrap();
                sqlx::query(
                    "INSERT INTO custom_rules
                     (workspace_id, id, title, description, passes_when, fails_when,
                      cadence_hours, created_by_member_id, request_id)
                 VALUES ($1, $2, $3, 'Synthetic self-reported rule',
                         'Script reported pass', 'Script reported fail', 24, 'operator', $4)",
                )
                .bind(&ws)
                .bind(rule_id)
                .bind(rule_title)
                .bind(request_key)
                .execute(&pool)
                .await
                .unwrap();
                sqlx::query(
                "INSERT INTO checks
                     (workspace_id, id, title, description, repository, checked_at, status, rule)
                 VALUES ($1, $2, $3, 'Synthetic fixture', $4, $5::timestamptz, $6::check_status, 'Fixture')",
            )
            .bind(&ws)
            .bind(check_id)
            .bind(title)
            .bind(repository)
            .bind(checked_at)
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
                sqlx::query(
                "INSERT INTO custom_rule_results
                     (workspace_id, check_id, rule_id, api_token_id, idempotency_key, request_digest,
                      subject, reported_outcome, observed_at, coverage, coverage_reason)
                 VALUES ($1, $2, $3, $4, $5, decode(repeat('cd', 32), 'hex'),
                         $6, $7::text::check_status, $8::timestamptz, 'complete', NULL)",
            )
            .bind(&ws)
            .bind(check_id)
            .bind(rule_id)
            .bind(token_id)
            .bind(request_key)
            .bind(repository)
            .bind(status)
            .bind(checked_at)
            .execute(&pool)
            .await
            .unwrap();
            }
        };

    // Self-reported check whose check title/repository/id do not contain its custom rule id or title.
    insert_self_reported_check(
        workspace.clone(),
        "chk-self-reported",
        "Nightly database check",
        "billing-primary-db",
        "2026-10-01T09:59:00Z",
        "passed",
        "custom.dr-restore-drill",
        "Quarterly Disaster Recovery Verification",
        "sr-own",
    )
    .await;
    // Foreign workspace mirrors the same custom rule id/title, plus a colliding check_id with a foreign-only rule.
    insert_self_reported_check(
        foreign_workspace.clone(),
        "foreign-self-reported",
        "Nightly database check",
        "billing-primary-db",
        "2026-12-10T10:01:00Z",
        "passed",
        "custom.dr-restore-drill",
        "Quarterly Disaster Recovery Verification",
        "sr-foreign",
    )
    .await;
    insert_self_reported_check(
        foreign_workspace.clone(),
        "chk-no-provider",
        "Foreign workspace check",
        "foreign/repo",
        "2026-12-10T10:02:00Z",
        "passed",
        "foreign.only-rule",
        "Foreign Workspace Secret Rule",
        "sr-foreign-collide",
    )
    .await;

    let reviewer = sign_in(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("chk-aws-s3"),
    )
    .await;

    let read = |query: &[(&str, &str)]| {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(query)
            .finish();
        format!("/api/check-summaries?{encoded}")
    };

    // 1. Search finds checks past page 1 by rule_id and target_name, never leaking foreign data.
    let (status, by_rule) = get(
        &app,
        &read(&[("search", "AWS.S3-PUBLIC-ACCESS")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_rule}");
    assert_eq!(summary_ids(&by_rule), ["chk-aws-s3"]);

    let (status, by_target) = get(
        &app,
        &read(&[("search", "aws production account")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_target}");
    assert_eq!(summary_ids(&by_target), ["chk-aws-s3"]);

    // Search matches self-reported checks by custom rule ID and title within workspace scope only.
    let (status, by_custom_rule_id) = get(
        &app,
        &read(&[("search", "CUSTOM.DR-RESTORE-DRILL")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_custom_rule_id}");
    assert_eq!(summary_ids(&by_custom_rule_id), ["chk-self-reported"]);

    let (status, by_custom_rule_title) = get(
        &app,
        &read(&[("search", "disaster recovery verification")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_custom_rule_title}");
    assert_eq!(summary_ids(&by_custom_rule_title), ["chk-self-reported"]);

    for query in ["foreign.only-rule", "Foreign Workspace Secret Rule"] {
        let (status, body) = get(&app, &read(&[("search", query)]), Some(&operator)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(summary_ids(&body).is_empty(), "{query}: {body}");
    }

    let (status, custom_with_provider) = get(
        &app,
        &read(&[
            ("search", "custom.dr-restore-drill"),
            ("provider", "github"),
        ]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{custom_with_provider}");
    assert!(summary_ids(&custom_with_provider).is_empty());

    // 2. Connector filter (`provider`) keeps only checks from the named connector(s).
    let (status, aws_only) = get(&app, &read(&[("provider", "aws")]), Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{aws_only}");
    assert_eq!(summary_ids(&aws_only), ["chk-aws-s3"]);

    let (status, gh_and_gws) = get(
        &app,
        &read(&[("provider", "github,google_workspace")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gh_and_gws}");
    assert_eq!(
        summary_ids(&gh_and_gws),
        ["chk-gh-payments", "chk-gh-payments-v2", "chk-gws-2sv"]
    );

    let (status, gh_failed) = get(
        &app,
        &read(&[("provider", "github"), ("result", "failed")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gh_failed}");
    assert_eq!(summary_ids(&gh_failed), ["chk-gh-payments"]);

    for bad in ["", "github,", "GitHub", "unknown_connector"] {
        assert_eq!(
            get(&app, &read(&[("provider", bad)]), Some(&operator)).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "provider={bad:?}"
        );
    }

    // 3. Repository filter matches exact repository or target_name case-insensitively (never prefix matches).
    let (status, by_repo) = get(
        &app,
        &read(&[("repository", "  northwind/payments-api  ")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_repo}");
    assert_eq!(
        summary_ids(&by_repo),
        ["chk-gh-payments", "chk-no-provider"]
    );

    let (status, by_target_name) = get(
        &app,
        &read(&[("repository", "  aws production account  ")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_target_name}");
    assert_eq!(summary_ids(&by_target_name), ["chk-aws-s3"]);

    let (status, target_prefix) = get(
        &app,
        &read(&[("repository", "AWS Production")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{target_prefix}");
    assert!(summary_ids(&target_prefix).is_empty());

    let (status, repo_and_provider) = get(
        &app,
        &read(&[
            ("repository", "northwind/payments-api"),
            ("provider", "github"),
        ]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{repo_and_provider}");
    assert_eq!(summary_ids(&repo_and_provider), ["chk-gh-payments"]);

    // Blank repository behaves as unfiltered; NUL byte is refused.
    let (status, blank_repo) = get(&app, &read(&[("repository", "   ")]), Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{blank_repo}");
    assert_eq!(
        summary_ids(&blank_repo).len(),
        usize::from(super::DEFAULT_PAGE_SIZE)
    );
    assert_eq!(
        get(
            &app,
            "/api/check-summaries?repository=bad%00repo",
            Some(&operator)
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // 4. Cursor pagination preserves provider filters across pages.
    let (status, page1) = get(
        &app,
        &read(&[("provider", "github"), ("limit", "1")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(summary_ids(&page1), ["chk-gh-payments"]);
    let cursor = &page1["nextCursor"];
    let (status, page2) = get(
        &app,
        &read(&[
            ("provider", "github"),
            ("limit", "1"),
            ("afterCheckedAt", cursor["checkedAt"].as_str().unwrap()),
            ("afterId", cursor["id"].as_str().unwrap()),
        ]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(summary_ids(&page2), ["chk-gh-payments-v2"]);
    assert!(page2["nextCursor"].is_null());

    // 5. Filtered provider/repository reads do not append extra evidence_read activity events.
    let reads_before = evidence_read_events(&pool, &workspace, "operator").await;
    let (status, _) = get(&app, &read(&[("provider", "github")]), Some(&operator)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get(
        &app,
        &read(&[("repository", "northwind/payments-api")]),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        evidence_read_events(&pool, &workspace, "operator").await,
        reads_before
    );

    // 6. Reviewer scoping holds under every filter combination.
    let (status, rev_aws) = get(&app, &read(&[("provider", "aws")]), Some(&reviewer)).await;
    assert_eq!(status, StatusCode::OK, "{rev_aws}");
    assert_eq!(summary_ids(&rev_aws), ["chk-aws-s3"]);

    let (status, rev_target) = get(
        &app,
        &read(&[("repository", "AWS Production Account")]),
        Some(&reviewer),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_target}");
    assert_eq!(summary_ids(&rev_target), ["chk-aws-s3"]);

    for query in [
        &[("provider", "github")][..],
        &[("repository", "northwind/payments-api")][..],
        &[("repository", "Workspace Tenant C01abc")][..],
        &[("search", "github.change-approval")][..],
        &[("search", "custom.dr-restore-drill")][..],
        &[("search", "disaster recovery verification")][..],
    ] {
        let (status, hidden) = get(&app, &read(query), Some(&reviewer)).await;
        assert_eq!(status, StatusCode::OK, "{hidden}");
        assert!(summary_ids(&hidden).is_empty(), "{query:?}: {hidden}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overview_reports_collection_pause_only_to_internal_members_while_paused() {
    use chrono::{DateTime, Utc};
    use open_compliance_core::{
        capabilities::Preset,
        installation_identity::{self, ConfirmableInstallationMode},
        scratch_database::ScratchDatabase,
    };

    let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&base_url, "oc_ian629", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let state = AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let app = crate::app(state.clone(), Path::new("unused"));
        let admin = sign_in(&app, &pool, &workspace, "admin", Role::Operator, None).await;
        let manager = sign_in(&app, &pool, &workspace, "manager", Role::Operator, None).await;
        let owner = sign_in(&app, &pool, &workspace, "owner", Role::Operator, None).await;
        let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
        for (member_id, preset) in [
            ("manager", Preset::ComplianceManager),
            ("owner", Preset::ControlOwner),
        ] {
            sqlx::query(
                "UPDATE workspace_members SET presets = $3
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(&workspace)
            .bind(member_id)
            .bind(&[preset][..])
            .execute(&pool)
            .await
            .unwrap();
        }

        // In normal production mode, collectionPause is omitted for everyone.
        for cookie in [&admin, &manager, &owner, &reviewer] {
            let (status, body) = get(&app, "/api/overview", Some(cookie)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(body.get("collectionPause").is_none(), "{body}");
        }

        // After a restore, internal members see the paused state and backup time; reviewers and
        // the public demo never do.
        let backup_taken_at = DateTime::parse_from_rfc3339("2026-12-08T02:15:00Z")
            .unwrap()
            .with_timezone(&Utc);
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, None)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        let expected_unconfirmed = json!({
            "mode": "unconfirmed",
            "restoredFromBackupAt": "2026-12-08T02:15:00Z",
        });
        for cookie in [&admin, &manager, &owner] {
            let (status, body) = get(&app, "/api/overview", Some(cookie)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["collectionPause"], expected_unconfirmed);
        }
        let (status, reviewer_body) = get(&app, "/api/overview", Some(&reviewer)).await;
        assert_eq!(status, StatusCode::OK, "{reviewer_body}");
        assert!(
            reviewer_body.get("collectionPause").is_none(),
            "{reviewer_body}"
        );

        seed_demo(&pool).await.unwrap();
        let demo = crate::app(
            AppState {
                access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
                ..state
            },
            Path::new("unused"),
        );
        let (status, demo_body) = get(&demo, "/api/overview", None).await;
        assert_eq!(status, StatusCode::OK, "{demo_body}");
        assert!(demo_body.get("collectionPause").is_none(), "{demo_body}");

        // Confirming drill keeps collectionPause visible in drill mode for internal members.
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::confirm(
                &mut tx,
                ConfirmableInstallationMode::Drill,
                "admin",
                Some(ORIGIN),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let (status, drill_body) = get(&app, "/api/overview", Some(&manager)).await;
        assert_eq!(status, StatusCode::OK, "{drill_body}");
        assert_eq!(
            drill_body["collectionPause"],
            json!({
                "mode": "drill",
                "restoredFromBackupAt": "2026-12-08T02:15:00Z",
            })
        );

        // Restoring again and confirming production clears collectionPause.
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, None)
                .await
                .unwrap();
            installation_identity::confirm(
                &mut tx,
                ConfirmableInstallationMode::Production,
                "admin",
                Some(ORIGIN),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let (status, resumed_body) = get(&app, "/api/overview", Some(&manager)).await;
        assert_eq!(status, StatusCode::OK, "{resumed_body}");
        assert!(
            resumed_body.get("collectionPause").is_none(),
            "{resumed_body}"
        );
    })
    .await;
}
