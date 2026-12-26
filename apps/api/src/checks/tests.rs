use std::{collections::BTreeSet, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use open_compliance_connectors::{
    checks::note_configured_targets,
    connector_contract::{Provider, google, store},
    connector_inventory::store::set_connected,
    saved_settings::{Scope, switch},
};

use super::seed_demo;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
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

/// How many results each reader counts now: current runs, totals, Tests and a control's own test.
async fn counted_everywhere(
    app: &Router,
    operator: &str,
    reviewer: &str,
) -> Vec<(&'static str, i64)> {
    let mut counted = Vec::new();
    for cookie in [operator, reviewer] {
        let current = get(app, "/api/check-summaries?current=true", Some(cookie)).await;
        counted.push((
            "current runs",
            current.1["checks"].as_array().unwrap().len() as i64,
        ));
        let totals = get(app, "/api/overview", Some(cookie)).await.1;
        counted.push(("overview", totals["total"].as_i64().unwrap()));
        let tests = get(app, "/api/test-catalog", Some(cookie)).await.1;
        let entries = tests["entries"].as_array().unwrap().iter();
        counted.push((
            "tests",
            entries
                .flat_map(|rule| rule["scopes"].as_array().unwrap())
                .filter(|scope| scope["lapsed"] != true)
                .count() as i64,
        ));
    }
    let controls = get(app, "/api/controls", Some(operator)).await.1;
    let health = &controls["controls"][0]["health"];
    counted.push((
        "control",
        health["passedChecks"].as_i64().unwrap() + health["failedChecks"].as_i64().unwrap(),
    ));
    counted
}

/// Makes the two tied runs results of `target` on `provider`.
async fn read_from(pool: &PgPool, workspace: &str, provider: &str, target: &str) {
    sqlx::query(
        "WITH records AS (
             UPDATE connector_check_records SET provider = $2, target_id = $3
             WHERE workspace_id = $1 AND check_id LIKE 'run-_'
         )
         UPDATE live_connector_heads SET provider = $2, target_id = $3
         WHERE workspace_id = $1 AND check_id LIKE 'run-_'",
    )
    .bind(workspace)
    .bind(provider)
    .bind(target)
    .execute(pool)
    .await
    .unwrap();
}

/// Makes the tied runs those of another test, read a moment ago, and the control's own test that one.
async fn set_rule(pool: &PgPool, workspace: &str, rule: &str) {
    sqlx::query(
        "WITH records AS (
             UPDATE connector_check_records SET rule_id = $2
             WHERE workspace_id = $1 AND check_id LIKE 'run-_'
         ), heads AS (
             UPDATE live_connector_heads SET rule_id = $2, checked_at = now()
             WHERE workspace_id = $1 AND check_id LIKE 'run-_'
         ), control AS (
             UPDATE program_controls SET automated_rule = $2 || '@1'
             WHERE workspace_id = $1 AND title = 'Tested control'
         )
         UPDATE checks SET checked_at = now() WHERE workspace_id = $1 AND id LIKE 'run-_'",
    )
    .bind(workspace)
    .bind(rule)
    .execute(pool)
    .await
    .unwrap();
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
    // The test catalog is the largest of the responses read here.
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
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
    let (status, totals) = get(app, "/api/overview?sourceCounts=false", cookie).await;
    assert_eq!(status, StatusCode::OK, "{totals}");
    let fields = expected.as_object_mut().unwrap();
    fields.remove("repositoryCount");
    fields.remove("tenantCount");
    assert_eq!(totals, expected);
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
    // A page can end inside a band or straddle two. Counts always cover the
    // whole filtered scope, including rows before the current cursor.
    for (cookie, filter, expected, counts) in [
        (
            &operator,
            "",
            vec![
                "recent-a", "fourth", "oldest", "recent-b", "fifth", "third", "older",
            ],
            json!({"failed":3,"insufficient_evidence":2,"passed":2}),
        ),
        (
            &reviewer,
            "&repository=fixture/api",
            vec!["recent-b"],
            json!({"insufficient_evidence":1}),
        ),
        (&ungranted, "", vec![], json!({})),
        (
            &foreign,
            "",
            vec!["foreign-only", "recent-a"],
            json!({"passed":2}),
        ),
    ] {
        let mut path = "/api/check-summaries?limit=2".to_owned();
        let mut ids = Vec::new();
        loop {
            let grouped = format!("{path}&groupByResult=true{filter}");
            let (status, page) = get(&app, &grouped, Some(cookie)).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            assert_eq!(page["resultCounts"], counts);
            let rows = page["checks"].as_array().unwrap();
            ids.extend(
                rows.iter()
                    .map(|row| row["id"].as_str().unwrap().to_owned()),
            );
            let cursor = &page["nextCursor"];
            if cursor.is_null() {
                break;
            }
            assert_eq!(rows.len(), 2);
            assert!(ids.len() < expected.len());
            path = next_summary_page(cursor);
            let legacy = format!("{path}&groupByResult=true{filter}");
            assert_eq!(
                get(&app, &legacy, Some(cookie)).await.0,
                StatusCode::BAD_REQUEST
            );
            path.push_str(&format!(
                "&afterResult={}",
                cursor["status"].as_str().unwrap()
            ));
        }
        assert_eq!(ids, expected);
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

    // A search in the reader's language finds a built-in test by its title there, in their own
    // workspace only: typed with either Turkish i, a straight apostrophe or part of the number.
    sqlx::query(
        "UPDATE checks SET title = shown.title
         FROM (VALUES ('fourth', 'Change approval #712'), ('third', 'MFA for IAM administrators'),
                      ('fifth', 'Jira Cloud access request approvals')) AS shown(id, title)
         WHERE checks.workspace_id = $1 AND checks.id = shown.id",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    for (cookie, language, search, found) in [
        (
            &operator,
            "tr",
            "DE\u{11e}\u{130}\u{15e}\u{130}KL\u{130}K ONAYI",
            1,
        ),
        (&operator, "tr", "iam y\u{f6}netici", 1),
        (&operator, "tr", "onay\u{131} #71", 1),
        (&operator, "tr", "onay\u{131} #713", 0),
        (&operator, "tr", "change approval", 1),
        (&operator, "fr", "demandes d'acc\u{e8}s jira", 1),
        (&operator, "de", "onay\u{131}", 0),
        (&operator, "en", "onay\u{131}", 0),
        (&foreign, "tr", "onay\u{131}", 0),
    ] {
        let typed = search
            .bytes()
            .map(|byte| format!("%{byte:02X}"))
            .collect::<String>();
        for (path, rows) in [
            ("/api/check-summaries?search", "checks"),
            ("/api/audit-engagements/evidence-candidates?search", "items"),
            (
                "/api/workspace/activity/records?recordType=check&search",
                "records",
            ),
        ] {
            let uri = format!("{path}={typed}&language={language}");
            let (status, page) = get(&app, &uri, Some(cookie)).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            assert_eq!(
                page[rows].as_array().unwrap().len(),
                found,
                "{path} {language} {search}"
            );
        }
        let uri = format!("/api/my-work?q={typed}&language={language}");
        assert_eq!(get(&app, &uri, Some(cookie)).await.0, StatusCode::OK);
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
             SELECT $1, id, id, 'Fixture', 'fixture/api', now(), status::check_status, 'Fixture'
             FROM (VALUES ('run-a', 'failed'), ('run-b', 'passed')) AS data(id, status)
             RETURNING workspace_id, id
         )
         INSERT INTO connector_check_records (workspace_id, check_id, provider, rule_id,
             rule_version, target_id, target_name, coverage, coverage_reasons, record)
         SELECT workspace_id, id, 'aws', 'aws-s3-account-public-access-block', '1', 'target', 'Target', 'complete', '{}', '{}'
         FROM runs",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_controls (workspace_id, title, objective, scope, owner_member_id,
             applicability, next_review_on, created_by_member_id, request_id, evidence_cadence,
             automated_rule)
         VALUES ($1, 'Tested control', 'Fixture', 'Fixture', 'operator', 'applicable', '2027-03-01',
                 'operator', 'tested-control', 'continuous_automated', 'aws-s3-account-public-access-block@1')",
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

        // Once a member disconnects its source, turns it off or removes its settings, or it is too
        // old, a pass counts nowhere, for an auditor as for the operator; a failure stays.
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'ungranted', $2)",
        )
        .bind(&workspace)
        .bind(winner)
        .execute(&pool)
        .await
        .unwrap();
        // The Tests page shows an auditor what an engagement of theirs selects.
        crate::test_catalog::tests::select_for_reviewer(&pool, &workspace, "ungranted", winner)
            .await;
        let removals = "DELETE FROM connector_settings_removals WHERE workspace_id = $1";
        for (lose, restore) in [
            (
                "INSERT INTO connector_inventory (workspace_id, provider, resources,
                     updated_by_member_id, disconnected_by_member_id, disconnected_at)
                 VALUES ($1, 'aws', '{account}', 'operator', 'operator', now())",
                "DELETE FROM connector_inventory WHERE workspace_id = $1",
            ),
            (
                "INSERT INTO connector_switches (workspace_id, provider, updated_by_member_id)
                 VALUES ($1, 'aws', 'operator')",
                "DELETE FROM connector_switches WHERE workspace_id = $1",
            ),
            // A run that ends after the removal read with settings that are gone.
            (
                "INSERT INTO connector_settings_removals
                     (workspace_id, provider, removed_at, removed_by_member_id)
                 VALUES ($1, 'aws', now() - interval '1 day', 'operator')",
                removals,
            ),
            // Saving settings again does not bring back what the removed ones read.
            (
                "INSERT INTO connector_settings_removals
                     (workspace_id, provider, removed_at, removed_by_member_id, restored_at)
                 VALUES ($1, 'aws', now() - interval '1 day', 'operator', now())",
                removals,
            ),
            (
                "UPDATE checks SET checked_at = now() - interval '9 days'
                 WHERE workspace_id = $1 AND id LIKE 'run-_'",
                "UPDATE checks SET checked_at = now() WHERE workspace_id = $1 AND id LIKE 'run-_'",
            ),
        ] {
            let before = counted_everywhere(&app, &operator, &ungranted).await;
            assert!(before.iter().all(|(_, count)| *count > 0), "{before:?}");
            sqlx::query(lose)
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
            let after = counted_everywhere(&app, &operator, &ungranted).await;
            let lost = i64::from(winner == "run-b");
            for ((reader, count), (_, left)) in before.iter().zip(&after) {
                assert_eq!(*left, count - lost, "{reader} after {lose}");
            }
            sqlx::query(restore)
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
        }

        // A repository taken out of scope takes its results along, a failure too, on every code host.
        // Back in scope only a pull request's failure returns: no run replaces it.
        for (host, target, table, decide) in [
            (
                "github",
                "42#7",
                "github_repositories",
                "INSERT INTO github_repositories (workspace_id, installation_id, repository_id,
                     full_name, accessible, decision, reason, decided_name, decided_by_member_id,
                     decided_at)
                 VALUES ($1, 1, 42, 'fixture/api', true, 'out_of_scope', 'Archived',
                         'fixture/api', 'operator', now())",
            ),
            (
                "gitlab",
                "42",
                "gitlab_projects",
                "INSERT INTO gitlab_projects (workspace_id, project_id, path_with_namespace,
                     decision, decided_by_member_id, decided_at)
                 VALUES ($1, 42, 'fixture/api', 'out_of_scope', 'operator', now())",
            ),
            (
                "bitbucket",
                "{42}",
                "bitbucket_repositories",
                "INSERT INTO bitbucket_repositories (workspace_id, repository_uuid, slug,
                     full_name, decision, decided_by_member_id, decided_at)
                 VALUES ($1, '{42}', 'api', 'fixture/api', 'out_of_scope', 'operator', now())",
            ),
            (
                "azure_devops",
                "repo-42",
                "azure_devops_repositories",
                "INSERT INTO azure_devops_repositories (workspace_id, repository_id, project_id,
                     project_name, name, decision, decided_by_member_id, decided_at)
                 VALUES ($1, 'repo-42', 'fixture', 'fixture', 'api', 'out_of_scope', 'operator', now())",
            ),
        ] {
            read_from(&pool, &workspace, host, target).await;
            let before = counted_everywhere(&app, &operator, &ungranted).await;
            assert!(before.iter().all(|(_, count)| *count > 0), "{before:?}");
            let path = format!("/api/checks/{winner}");
            let recorded = get(&app, &path, Some(&operator)).await.1;
            assert!(recorded.get("outOfScope").is_none(), "{host}: {recorded}");
            sqlx::query(decide)
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
            let after = counted_everywhere(&app, &operator, &ungranted).await;
            for ((reader, count), (_, left)) in before.iter().zip(&after) {
                assert_eq!(*left, count - 1, "{reader} on {host}");
            }
            let read = get(&app, &path, Some(&operator)).await.1;
            // The decision is no part of the check, whose digest names the evidence revision.
            assert_eq!(read["check"], recorded["check"], "{host}");
            let out = &read["outOfScope"];
            assert!(out["since"].is_string(), "{host}: {read}");
            assert_eq!(out["decidedBy"]["id"], "operator", "{host}: {read}");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {table} SET decision = 'selected'{} WHERE workspace_id = $1",
                if host == "github" {
                    ", reason = NULL, decided_by_member_id = NULL"
                } else {
                    ""
                }
            )))
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
            // A failed pull request counts again. Everything else waits for the next run: the test
            // and the control say insufficient evidence, and no total counts the old result.
            let returned = counted_everywhere(&app, &operator, &ungranted).await;
            let counts_again = target.contains('#') && winner == "run-a";
            for (((reader, count), (_, left)), (_, back)) in
                before.iter().zip(&after).zip(&returned)
            {
                let expected = if counts_again || *reader == "tests" {
                    count
                } else {
                    left
                };
                assert_eq!(back, expected, "{reader} on {host}");
            }
            let controls = get(&app, "/api/controls", Some(&operator)).await.1;
            let health = &controls["controls"][0]["health"];
            assert_eq!(
                health["insufficientChecks"],
                i64::from(!counts_again),
                "{host}: {health}"
            );
            if winner == "run-b" && host == "gitlab" {
                // Until a run reads it again, a pass elsewhere does not speak for the repository.
                for (statement, waits_for) in [
                    (
                        "WITH records AS (
                             UPDATE connector_check_records SET target_id = '43'
                             WHERE workspace_id = $1 AND check_id = 'run-b'
                         )
                         INSERT INTO live_connector_heads
                             (workspace_id, provider, rule_id, target_id, scope, check_id, checked_at)
                         SELECT workspace_id, provider, rule_id, given.target, scope, given.id,
                                checked_at
                         FROM live_connector_heads,
                              (VALUES ('43', 'run-b'), ('42', 'run-a')) AS given(target, id)
                         WHERE workspace_id = $1 AND check_id = 'run-b'
                         ON CONFLICT (workspace_id, provider, rule_id, target_id, scope)
                         DO UPDATE SET check_id = excluded.check_id",
                        Some("42"),
                    ),
                    (
                        "WITH read AS (
                             UPDATE checks SET checked_at = now(), status = 'passed'
                             WHERE workspace_id = $1 AND id = 'run-a'
                         )
                         UPDATE live_connector_heads SET checked_at = now()
                         WHERE workspace_id = $1 AND check_id = 'run-a'",
                        None,
                    ),
                    // The same for a selected one that no run has read yet. The catalogue asks by
                    // the rule's own connector, so the results are a GitLab test's from here.
                    (
                        "WITH records AS (
                             UPDATE connector_check_records SET rule_id = 'gitlab-merged-mr-approved'
                             WHERE workspace_id = $1 AND check_id IN ('run-a', 'run-b')
                         ), heads AS (
                             UPDATE live_connector_heads SET rule_id = 'gitlab-merged-mr-approved'
                             WHERE workspace_id = $1 AND check_id IN ('run-a', 'run-b')
                         ), control AS (
                             UPDATE program_controls
                             SET automated_rule = 'gitlab-merged-mr-approved@1'
                             WHERE workspace_id = $1 AND title = 'Tested control'
                         )
                         INSERT INTO gitlab_projects (workspace_id, project_id,
                             path_with_namespace, decision, decided_by_member_id, decided_at)
                         VALUES ($1, 44, 'fixture/never-read', 'selected', 'operator', now())",
                        Some("44"),
                    ),
                ] {
                    sqlx::query(statement)
                        .bind(&workspace)
                        .execute(&pool)
                        .await
                        .unwrap();
                    let controls = get(&app, "/api/controls", Some(&operator)).await.1;
                    let health = &controls["controls"][0]["health"];
                    assert_eq!(health["passedChecks"] == 0, waits_for.is_some(), "{health}");
                    let tests = get(&app, "/api/test-catalog", Some(&operator)).await.1;
                    let unread = tests["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .flat_map(|rule| rule["scopes"].as_array().unwrap())
                        .find(|scope| scope["result"] == "insufficient_evidence")
                        .map(|scope| scope["targetId"].as_str().unwrap());
                    assert_eq!(unread, waits_for);
                    // A reviewer is not told the name of a repository without a shared result.
                    let shared = get(&app, "/api/test-catalog", Some(&ungranted)).await.1;
                    assert!(!shared.to_string().contains("never-read"), "{shared}");
                }
                // Attached to the control, the passed checks don't hide what its test lacks.
                for statement in [
                    "INSERT INTO review_evidence_receipts
                         (workspace_id, check_id, evidence_revision_digest, evidence)
                     SELECT $1, id, 'sha256:' || repeat('a', 64), '{}' FROM checks
                     WHERE workspace_id = $1 AND id IN ('run-a', 'run-b')
                     ON CONFLICT DO NOTHING",
                    "INSERT INTO control_evidence_links
                         (workspace_id, control_id, control_revision, check_id,
                          evidence_revision_digest, check_title, result, checked_at,
                          linked_by_member_id)
                     SELECT $1, control.id, 1, checks.id, 'sha256:' || repeat('a', 64), checks.title,
                            checks.status, checks.checked_at, 'operator'
                     FROM checks JOIN program_controls control USING (workspace_id)
                     WHERE workspace_id = $1 AND checks.id IN ('run-a', 'run-b')
                       AND control.title = 'Tested control'",
                ] {
                    sqlx::query(statement)
                        .bind(&workspace)
                        .execute(&pool)
                        .await
                        .unwrap();
                }
                let controls = get(&app, "/api/controls", Some(&operator)).await.1;
                let health = &controls["controls"][0]["health"];
                assert_eq!(health["state"], "check_insufficient", "{health}");
                sqlx::query("DELETE FROM control_evidence_links WHERE workspace_id = $1")
                    .bind(&workspace)
                    .execute(&pool)
                    .await
                    .unwrap();
                sqlx::query(
                    "WITH added AS (
                         DELETE FROM live_connector_heads
                         WHERE workspace_id = $1 AND check_id = 'run-a'
                     ), records AS (
                         UPDATE connector_check_records
                         SET rule_id = 'aws-s3-account-public-access-block'
                         WHERE workspace_id = $1 AND check_id IN ('run-a', 'run-b')
                     ), heads AS (
                         UPDATE live_connector_heads
                         SET rule_id = 'aws-s3-account-public-access-block'
                         WHERE workspace_id = $1 AND check_id = 'run-b'
                     ), control AS (
                         UPDATE program_controls
                         SET automated_rule = 'aws-s3-account-public-access-block@1'
                         WHERE workspace_id = $1 AND title = 'Tested control'
                     )
                     UPDATE checks SET status = 'failed', checked_at = tied.checked_at
                     FROM checks tied
                     WHERE checks.workspace_id = $1 AND checks.id = 'run-a'
                       AND (tied.workspace_id, tied.id) = ($1, 'run-b')",
                )
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
            }
        }
        sqlx::query(
            "WITH github AS (DELETE FROM github_repositories WHERE workspace_id = $1),
                  gitlab AS (DELETE FROM gitlab_projects WHERE workspace_id = $1),
                  bitbucket AS (DELETE FROM bitbucket_repositories WHERE workspace_id = $1)
             DELETE FROM azure_devops_repositories WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        // The connector reads another account now: no run can end the wait for the old repository.
        let controls = get(&app, "/api/controls", Some(&operator)).await.1;
        let health = &controls["controls"][0]["health"];
        assert_eq!(health["insufficientChecks"], 0, "{health}");
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM connector_repositories_left
             WHERE workspace_id = $1 AND returned_at IS NULL AND left_by_member_id IS NULL
               AND provider IN ('gitlab', 'bitbucket', 'azure_devops')",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(kept, 3, "gone with its account, which nobody decided");
        // The next winner's results are on the same repositories.
        sqlx::query("DELETE FROM connector_repositories_left WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();

        // The same for a subscription, project, email domain or website that is no longer read,
        // which nobody decided.
        for provider in [
            Provider::Azure,
            Provider::GoogleCloud,
            Provider::EmailDomain,
            Provider::Websites,
            Provider::AzureDevops,
        ] {
            read_from(&pool, &workspace, provider.as_str(), "cloud-42").await;
            sqlx::query(
                "INSERT INTO remediation_tasks
                     (workspace_id, source_kind, source_id, failure_check_id, first_failure_check_id,
                      owner_member_id, opened_by, assigned_by, severity, default_due_on, due_on)
                 VALUES ($1, 'connector_check', connector_check_subject($1, $2), $2, $2,
                         'operator', 'operator', 'operator', 'high', current_date, current_date)",
            )
            .bind(&workspace)
            .bind(winner)
            .execute(&pool)
            .await
            .unwrap();
            let before = counted_everywhere(&app, &operator, &ungranted).await;
            assert!(before.iter().all(|(_, count)| *count > 0), "{before:?}");
            for (reads, left, insufficient) in
                [("cloud-42", 0, 0), ("cloud-43", 1, 0), ("cloud-42", 1, 1)]
            {
                let listed = match provider {
                    Provider::EmailDomain if reads == "cloud-42" => {
                        "INSERT INTO email_domains
                             (workspace_id, name, sends_mail, selectors, added_by_member_id)
                         VALUES ($1, 'cloud-42', false, '{}', 'operator')
                         ON CONFLICT DO NOTHING"
                    }
                    Provider::EmailDomain => "DELETE FROM email_domains WHERE workspace_id = $1",
                    Provider::Websites if reads == "cloud-42" => {
                        "INSERT INTO websites (workspace_id, name, added_by_member_id)
                         VALUES ($1, 'cloud-42', 'operator')
                         ON CONFLICT DO NOTHING"
                    }
                    Provider::Websites => "DELETE FROM websites WHERE workspace_id = $1",
                    Provider::AzureDevops if reads == "cloud-42" => {
                        "INSERT INTO azure_devops_projects (workspace_id, project_id, name)
                         VALUES ($1, 'cloud-42', 'Payments')
                         ON CONFLICT DO NOTHING"
                    }
                    Provider::AzureDevops => {
                        "DELETE FROM azure_devops_projects WHERE workspace_id = $1"
                    }
                    _ => {
                        let reads = [reads.to_owned()];
                        assert!(
                            note_configured_targets(&pool, &workspace, provider, &reads)
                                .await
                                .unwrap()
                        );
                        "SELECT $1"
                    }
                };
                sqlx::query(listed)
                    .bind(&workspace)
                    .execute(&pool)
                    .await
                    .unwrap();
                let now = counted_everywhere(&app, &operator, &ungranted).await;
                for ((reader, count), (_, counted)) in before.iter().zip(&now) {
                    // Read again, its test waits for the next run and says so.
                    let left = left - i64::from(insufficient == 1 && *reader == "tests");
                    assert_eq!(*counted, count - left, "{reader} reading {reads}");
                }
                let controls = get(&app, "/api/controls", Some(&operator)).await.1;
                let health = &controls["controls"][0]["health"];
                assert_eq!(health["insufficientChecks"], insufficient, "{health}");
                let path = format!("/api/checks/{winner}");
                let read = get(&app, &path, Some(&operator)).await.1;
                assert_eq!(
                    read.get("outOfScope").is_some(),
                    reads == "cloud-43",
                    "{read}"
                );
                // Its open task can be closed without proof only while no run can give one.
                let closable: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM removed_connector_check_records
                                    WHERE workspace_id = $1 AND check_id = $2)",
                )
                .bind(&workspace)
                .bind(winner)
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(closable, reads == "cloud-43");
            }
            // One it is to read and never has holds back a pass on the others, until it is no longer
            // to be read.
            let rule = match provider {
                Provider::Azure => crate::azure::rules::NSG_NO_SSH.id,
                Provider::GoogleCloud => crate::google_cloud::rules::NO_PUBLIC_SSH.id,
                _ => "",
            };
            if winner == "run-b" && !rule.is_empty() {
                set_rule(&pool, &workspace, rule).await;
                for (reads, waits_for) in [
                    (vec!["cloud-42"], None),
                    (vec!["cloud-42", "cloud-43"], Some("cloud-43")),
                    (vec!["cloud-42"], None),
                ] {
                    let reads: Vec<String> = reads.into_iter().map(str::to_owned).collect();
                    assert!(
                        note_configured_targets(&pool, &workspace, provider, &reads)
                            .await
                            .unwrap()
                    );
                    let controls = get(&app, "/api/controls", Some(&operator)).await.1;
                    let health = &controls["controls"][0]["health"];
                    assert_eq!(health["passedChecks"] == 0, waits_for.is_some(), "{health}");
                    let tests = get(&app, "/api/test-catalog", Some(&operator)).await.1;
                    let unread = tests["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .flat_map(|rule| rule["scopes"].as_array().unwrap())
                        .find(|scope| scope["result"] == "insufficient_evidence")
                        .map(|scope| scope["targetId"].as_str().unwrap());
                    assert_eq!(unread, waits_for);
                    let shared = get(&app, "/api/test-catalog", Some(&ungranted)).await.1;
                    assert!(!shared.to_string().contains("cloud-43"), "{shared}");
                }
                set_rule(&pool, &workspace, "aws-s3-account-public-access-block").await;
            }
            sqlx::query("DELETE FROM remediation_tasks WHERE workspace_id = $1")
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
        }

        // A result on another account ends the former one's, and only then: a custom test's stay, and
        // a run that began before the change and ends after it does not bring the former one back.
        let (former, current) = ("C03north42", "C03north43");
        read_from(&pool, &workspace, "google_workspace", former).await;
        sqlx::query(
            "INSERT INTO live_connector_heads
                 (workspace_id, provider, rule_id, target_id, scope, check_id, checked_at)
             VALUES ($1, 'google_workspace', 'custom.locked-screens', 'asset-inventory', '', $2,
                     now() - interval '1 hour')",
        )
        .bind(&workspace)
        .bind(winner)
        .execute(&pool)
        .await
        .unwrap();
        let before_change = chrono::Utc::now();
        // Back on the former account, a result that still doesn't pass is news again.
        for (account, late, gone, told) in [
            (former, false, vec![], true),
            (current, false, vec![former], true),
            (former, true, vec![former], false),
            (former, false, vec![current], true),
            (former, false, vec![current], false),
        ] {
            let started_at = if late {
                before_change
            } else {
                chrono::Utc::now()
            };
            let scope = open_compliance_google_workspace::Scope::new(
                account.to_owned(),
                vec!["201".to_owned()],
            )
            .unwrap();
            let result = google::result(&scope, started_at, chrono::Utc::now(), &[], None);
            let mut tx = pool.begin().await.unwrap();
            let check = store::record(&mut tx, &workspace, &result).await.unwrap();
            tx.commit().await.unwrap();
            let notices: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM notification_events
                 WHERE workspace_id = $1 AND target_id = $2",
            )
            .bind(&workspace)
            .bind(&check)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(notices == 1, told, "{account} late: {late}");
            let left: Vec<String> = sqlx::query_scalar(
                "SELECT repository_id FROM connector_repositories_left
                 WHERE workspace_id = $1 AND provider = 'google_workspace'
                   AND returned_at IS NULL",
            )
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(left, gone, "{account} late: {late}");
        }
        sqlx::query(
            "DELETE FROM checks WHERE workspace_id = $1 AND id IN (
                 SELECT check_id FROM connector_check_records
                 WHERE workspace_id = $1 AND target_id = ANY($2) AND check_id NOT LIKE 'run-_')",
        )
        .bind(&workspace)
        .bind([former, current])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "WITH left_behind AS (
                 DELETE FROM connector_repositories_left
                 WHERE workspace_id = $1 AND provider = 'google_workspace'
             )
             DELETE FROM live_connector_heads
             WHERE workspace_id = $1 AND rule_id = 'custom.locked-screens'",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        read_from(&pool, &workspace, "aws", "target").await;

        // Connecting or turning on again does not bring old passes back: it may be another account.
        let before = counted_everywhere(&app, &operator, &ungranted).await;
        let (scope, aws) = (Scope::Workspace(&workspace), Provider::Aws);
        for reconnects in [true, false] {
            if reconnects {
                sqlx::query(
                    "INSERT INTO connector_inventory (workspace_id, provider, resources,
                         updated_by_member_id, disconnected_by_member_id, disconnected_at)
                     VALUES ($1, 'aws', '{account}', 'operator', 'operator', now())",
                )
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
                let mut tx = pool.begin().await.unwrap();
                set_connected(&mut tx, &workspace, aws, true, "operator")
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            } else {
                for on in [false, true] {
                    let mut tx = pool.begin().await.unwrap();
                    assert!(switch(&mut tx, scope, aws, on, "operator").await.unwrap());
                    tx.commit().await.unwrap();
                }
            }
            let after = counted_everywhere(&app, &operator, &ungranted).await;
            let lost = i64::from(winner == "run-b");
            for ((reader, count), (_, left)) in before.iter().zip(&after) {
                assert_eq!(*left, count - lost, "{reader}, reconnects: {reconnects}");
            }
            for table in ["connector_settings_removals", "connector_inventory"] {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE workspace_id = $1"
                )))
                .bind(&workspace)
                .execute(&pool)
                .await
                .unwrap();
            }
        }
    }

    let finding = json!({"unit":"consoleUser","failing":1,"total":2,"itemLabels":["alex"]});
    sqlx::query(
        "INSERT INTO connector_check_records (workspace_id, check_id, provider, rule_id,
             rule_version, target_id, target_name, coverage, coverage_reasons, record)
         VALUES ($1, 'recent-a', 'aws', 'aws-iam-console-users-mfa', '1', 'example', 'Example',
                 'complete', '{}', $2)",
    )
    .bind(&workspace)
    .bind(json!({"finding": finding}))
    .execute(&pool)
    .await
    .unwrap();

    let path = "/api/checks/recent-a";
    assert_eq!(
        get(&app, path, Some(&operator)).await.1["check"]["finding"],
        finding
    );
    assert_eq!(
        get(&app, path, Some(&ungranted)).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(
        get(&app, path, Some(&foreign)).await.1["check"]
            .get("finding")
            .is_none()
    );
    assert!(
        !all_summaries(&app, Some(&operator))
            .await
            .to_string()
            .contains("alex")
    );

    let list = "/api/check-summaries?findingIds=recent-a,missing";
    let batch = get(&app, list, Some(&operator)).await.1;
    assert_eq!(batch["checks"].as_array().unwrap().len(), 1);
    assert_eq!(batch["checks"][0]["finding"], finding);
    assert_eq!(
        batch["checks"][0]["explanation"]["observations"][0]["detail"],
        "Only in evidence"
    );
    for cookie in [&ungranted, &foreign] {
        let (status, response) = get(&app, list, Some(cookie)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!response.to_string().contains("alex"));
        assert!(!response.to_string().contains("Only in evidence"));
    }

    sqlx::query(
        "UPDATE connector_check_records SET record = $2
         WHERE workspace_id = $1 AND check_id = 'recent-a'",
    )
    .bind(&workspace)
    .bind(json!({"failingResources": [
        {"id":"db-a","name":"orders"}, {"id":"db-a","name":"orders"},
        {"id":"db-b","name":"archive"}
    ]}))
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        get(&app, list, Some(&operator)).await.1["checks"][0]["finding"],
        json!({"unit":"resource","failing":2,"itemLabels":["orders","archive"]})
    );

    // Two members the route refuses read by a scope of their own: the owner of open tasks what these
    // name, every run of a connector task's subject too, also once its account is removed and the
    // subject has no head; an approver the checks with an exception proposal.
    sqlx::query(
        "INSERT INTO connector_check_records (workspace_id, check_id, provider, rule_id,
             rule_version, target_id, target_name, coverage, coverage_reasons, record)
         SELECT workspace_id, 'third', provider, rule_id, rule_version, target_id, target_name,
                coverage, coverage_reasons, '{}'
         FROM connector_check_records WHERE workspace_id = $1 AND check_id = 'recent-a'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    for (member, preset) in [
        ("assignee", Preset::Contributor),
        ("approver", Preset::Approver),
    ] {
        sign_in(&app, &pool, &workspace, member, Role::Operator, None).await;
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&workspace)
        .bind(member)
        .bind([preset])
        .execute(&pool)
        .await
        .unwrap();
    }
    for statement in [
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_check_id, first_failure_check_id,
              owner_member_id, opened_by, assigned_by, severity, default_due_on, due_on)
         VALUES ($1, 'connector_check', connector_check_subject($1, 'recent-a'), 'recent-a',
                 'recent-a', 'assignee', 'operator', 'operator', 'high', current_date, current_date),
                ($1, 'review_disposition', 'fourth', NULL, NULL,
                 'assignee', 'operator', 'operator', 'high', current_date, current_date)",
        "DELETE FROM live_connector_heads
         WHERE workspace_id = $1 AND rule_id = 'aws-iam-console-users-mfa'",
        "INSERT INTO review_evidence_receipts
             (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'oldest', 'sha256:' || repeat('b', 64), '{}')",
        "INSERT INTO check_exception_proposals
             (workspace_id, check_id, evidence_revision_digest, owner_member_id, reason, expires_at,
              proposed_by_member_id, request_id)
         VALUES ($1, 'oldest', 'sha256:' || repeat('b', 64), 'operator', 'Synthetic reason',
                 now() + interval '30 days', 'operator', 'overview')",
    ] {
        sqlx::query(statement)
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut connection = pool.acquire().await.unwrap();
    for (member, preset, recent) in [
        (
            "assignee",
            Preset::Contributor,
            vec!["recent-a", "third", "fourth"],
        ),
        ("approver", Preset::Approver, vec!["oldest"]),
    ] {
        let reader = access::Member::new(&workspace, member, Role::Operator, &[preset]);
        let read = super::overview(&mut connection, Some(&reader), true)
            .await
            .unwrap();
        let read = serde_json::to_value(read).unwrap();
        // The connector runs without a head are not current; the one check that stands alone is.
        assert_eq!(read["total"], 1, "{member}: {read}");
        assert_eq!(read["failed"], 1, "{member}: {read}");
        assert_eq!(read["repositoryCount"], 1, "{member}: {read}");
        assert_eq!(
            read["latestCheckedAt"],
            read["recentChecks"][0]["checkedAt"]
        );
        assert_eq!(recent_ids(&read), recent, "{member}");
        let list = super::summaries(
            &mut connection,
            Some(&reader),
            50,
            None,
            super::CheckSummaryFilters::default(),
        )
        .await
        .unwrap();
        let list = serde_json::to_value(list).unwrap();
        let listed: Vec<_> = list["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|check| check["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, recent, "{member}");
    }
    drop(connection);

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

fn next_summary_page(cursor: &Value) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("limit", "2")
        .append_pair("afterCheckedAt", cursor["checkedAt"].as_str().unwrap())
        .append_pair("afterId", cursor["id"].as_str().unwrap())
        .finish();
    format!("/api/check-summaries?{query}")
}
