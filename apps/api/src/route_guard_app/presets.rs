//! The presets of the permission matrix through the real router: what each one may do, what it
//! is refused, alike in every workspace, and the upgrade that keeps every operator's actions.

use std::{borrow::Cow, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};
use tower::ServiceExt;

use super::tests::sign_in_as;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset, UNCHANGED_INTERNAL_MEMBER},
    route_guard::{Declared, with_parameters},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
/// The last migration before presets existed.
const BEFORE_PRESETS: i64 = 97;

fn state(pool: PgPool) -> AppState {
    AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

async fn pool() -> PgPool {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match body {
        Some(value) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = send(app, method, path, cookie, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn wrong_role() -> (StatusCode, Value) {
    (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
}

fn definition(workspace: &str, actor: &str, request: &str, owner: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"requestId":request,
        "title":"Quarterly access review","objective":"Review who can reach production.",
        "scope":"Production","ownerMemberId":owner,"applicability":"applicable",
        "nextReviewOn":"2030-03-01"})
}

/// A control created by `manager` and owned by `owner`; returns its ID.
async fn control(app: &Router, workspace: &str, manager: (&str, &str), owner: &str) -> String {
    let (status, created) = call(
        app,
        Method::POST,
        "/api/controls",
        manager.1,
        Some(definition(
            workspace,
            manager.0,
            &format!("control-{owner}"),
            owner,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

fn revision(workspace: &str, actor: &str, request: &str, owner: &str) -> Value {
    let mut body = definition(workspace, actor, request, owner);
    body["expectedRevision"] = json!(1);
    body["title"] = json!("Quarterly access review, production and staging");
    body
}

fn manual_evidence(workspace: &str, actor: &str, request: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"requestId":request,"expectedRevision":1,
        "title":"Access review export","documentReference":"ACCESS_REVIEW_2026-03.pdf",
        "documentDigest":format!("sha256:{}", "a".repeat(64)),"evidenceOn":"2026-03-14"})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_control_owner_changes_their_own_controls_reads_the_others_and_manages_nothing() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "lena",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let own = control(&app, &workspace, ("priya", &manager), "omar").await;
    let other = control(&app, &workspace, ("priya", &manager), "lena").await;

    // Edits and evidence on the control they own.
    let (status, edited) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{own}/revisions"),
        &owner,
        Some(revision(&workspace, "omar", "own-edit", "omar")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    let mut evidence = manual_evidence(&workspace, "omar", "own-evidence");
    evidence["expectedRevision"] = json!(2);
    let (status, recorded) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{own}/manual-evidence"),
        &owner,
        Some(evidence),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");

    // Reads the other control, and is refused changing it or adding evidence to it.
    let (status, read) = call(
        &app,
        Method::GET,
        &format!("/api/controls/{other}/revisions"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, listed) = call(&app, Method::GET, "/api/controls", &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["controls"].as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("/api/controls/{other}/revisions"),
            &owner,
            Some(revision(&workspace, "omar", "other-edit", "lena")),
        )
        .await,
        wrong_role()
    );
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("/api/controls/{other}/manual-evidence"),
            &owner,
            Some(manual_evidence(&workspace, "omar", "other-evidence")),
        )
        .await,
        wrong_role()
    );

    // Connector, member and engagement management, and adding controls, are refused.
    for (method, path) in [
        (Method::GET, "/api/connectors/inventory"),
        (Method::GET, "/api/members"),
        (Method::POST, "/api/members"),
        (Method::GET, "/api/audit-engagements"),
        (Method::POST, "/api/audit-engagements"),
        (Method::POST, "/api/controls"),
    ] {
        let body = (method == Method::POST).then(|| json!({}));
        assert_eq!(
            call(&app, method.clone(), path, &owner, body).await,
            wrong_role(),
            "{method} {path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_contributor_sees_only_the_requests_and_tasks_assigned_to_them() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "dan",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let control = control(&app, &workspace, ("priya", &manager), "priya").await;
    let mut requests = Vec::new();
    for assignee in ["cara", "dan"] {
        let (status, asked) = call(
            &app,
            Method::POST,
            &format!("/api/controls/{control}/evidence-requests"),
            &manager,
            Some(json!({"workspaceId":workspace,"memberId":"priya",
                "requestId":format!("ask-{assignee}"),"expectedRevision":1,
                "assigneeMemberId":assignee,"prompt":"Upload the March access review export.",
                "dueOn":"2030-01-02"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        requests.push(asked["request"]["id"].as_str().unwrap().to_owned());
    }

    // Their own request opens; another member's reads as not found.
    let (status, own) = call(
        &app,
        Method::GET,
        &format!("/api/controls/{control}/evidence-requests/{}", requests[0]),
        &cara,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(
        call(
            &app,
            Method::GET,
            &format!("/api/controls/{control}/evidence-requests/{}", requests[1]),
            &cara,
            None,
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );

    // Their work list holds their own request only.
    let (status, work) = call(&app, Method::GET, "/api/my-work", &cara, None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let listed: Vec<String> = work
        .to_string()
        .match_indices(&format!("\"{}\"", requests[1]))
        .map(|(_, id)| id.to_owned())
        .collect();
    assert!(listed.is_empty(), "{work}");
    assert!(work.to_string().contains(&requests[0]), "{work}");

    // Remediation tasks: only those they own.
    for (owner, source) in [("cara", "finding-cara"), ("dan", "finding-dan")] {
        sqlx::query(
            "INSERT INTO remediation_tasks
                 (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
                  severity, default_due_on, due_on)
             VALUES ($1, 'external_finding', $2, $3, 'priya', 'priya', 'high', '2030-01-02',
                     '2030-01-02')",
        )
        .bind(&workspace)
        .bind(source)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (status, tasks) = call(&app, Method::GET, "/api/remediations", &cara, None).await;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    let owners: Vec<&str> = tasks["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["owner"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(owners, ["cara"], "{tasks}");
    let (status, every) = call(&app, Method::GET, "/api/remediations", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{every}");
    assert_eq!(every["tasks"].as_array().unwrap().len(), 2, "{every}");

    // The control register and program records stay closed to them.
    for path in [
        "/api/controls",
        &format!("/api/controls/{control}/evidence-requests"),
        "/api/program/policies",
        "/api/workspace/readiness/evidence-requests",
    ] {
        assert_eq!(
            call(&app, Method::GET, path, &cara, None).await,
            wrong_role(),
            "{path}"
        );
    }
}

/// One route of each capability group, for the boundary between presets.
const BOUNDARY: [(&str, &str); 9] = [
    ("GET", "/members"),
    ("POST", "/members/{member_id}/role"),
    ("GET", "/connectors/inventory"),
    ("GET", "/program/policies/{id}"),
    ("GET", "/audit-engagements/{id}"),
    (
        "POST",
        "/program/policies/{id}/revisions/{revision}/publish",
    ),
    ("POST", "/vendors/{id}/approval"),
    ("GET", "/controls/{id}/revisions"),
    ("POST", "/controls/{id}/manual-evidence"),
];

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_preset_is_refused_outside_its_capabilities_alike_for_every_workspace() {
    let pool = pool().await;
    let state = state(pool.clone());
    let declared: Vec<Declared> = crate::api_routes(&state.access).declared().to_vec();
    let app = crate::app(state, Path::new("unused"));
    let home = access::random_token().unwrap();
    let elsewhere = access::random_token().unwrap();
    let home_manager = sign_in_as(&pool, &app, &home, "priya", Role::Operator, &[]).await;
    let other_manager = sign_in_as(&pool, &app, &elsewhere, "noor", Role::Operator, &[]).await;
    let home_control = control(&app, &home, ("priya", &home_manager), "priya").await;
    let other_control = control(&app, &elsewhere, ("noor", &other_manager), "noor").await;

    let mut failures = Vec::new();
    for preset in PRESETS {
        let name = format!("{preset:?}").to_lowercase();
        let cookie = sign_in_as(&pool, &app, &home, &name, Role::Operator, &[preset]).await;
        let member = access::Member::new(&home, &name, Role::Operator, &[preset]);
        let mut refused = 0;
        for (method, path) in BOUNDARY {
            let route = declared
                .iter()
                .find(|route| route.method.as_str() == method && route.path == path)
                .unwrap_or_else(|| panic!("{method} {path} is declared"));
            if route.requirement.admits().unwrap().admits(&member) {
                continue;
            }
            refused += 1;
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let body = (method == Method::POST).then(|| json!({}));
            // The same refusal, byte for byte, for a record of their workspace, a record of
            // another workspace, and no record at all.
            let mut answers = Vec::new();
            for (id, member_id) in [
                (home_control.as_str(), "priya"),
                (other_control.as_str(), "noor"),
                ("999999999", "nobody"),
            ] {
                let uri = format!("/api{}", with_parameters(path, id)).replace(
                    &format!("/members/{id}/"),
                    &format!("/members/{member_id}/"),
                );
                answers.push(send(&app, method.clone(), &uri, &cookie, body.clone()).await);
            }
            let expected = (
                StatusCode::FORBIDDEN,
                br#"{"error":"role_not_allowed"}"#.to_vec(),
            );
            if answers.iter().any(|answer| *answer != expected) {
                failures.push(format!(
                    "{preset:?} {method} {path}: {:?}",
                    answers
                        .iter()
                        .map(|(status, body)| (status, String::from_utf8_lossy(body).into_owned()))
                        .collect::<Vec<_>>()
                ));
            }
        }
        if refused == 0 {
            failures.push(format!(
                "{preset:?} was refused none of the boundary routes"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_changes_presets_and_the_last_administrator_keeps_administration() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let omar = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let change = |role: &str, presets: Value, request: &str| {
        json!({"workspaceId":workspace,"memberId":"priya","requestId":request,
            "role":role,"presets":presets})
    };

    // The member holds the new presets and signs in again to use them.
    let (status, changed) = call(
        &app,
        Method::POST,
        "/api/members/omar/role",
        &priya,
        Some(change(
            "operator",
            json!(["contributor", "control_owner"]),
            "omar-presets",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(
        changed["member"]["presets"],
        json!(["control_owner", "contributor"])
    );
    let (status, _) = call(&app, Method::GET, "/api/session", &omar, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An external role holds no presets.
    let (status, refused) = call(
        &app,
        Method::POST,
        "/api/members/omar/role",
        &priya,
        Some(change("reviewer", json!(["contributor"]), "omar-reviewer")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    // The only administrator cannot give administration up.
    let (status, refused) = call(
        &app,
        Method::POST,
        "/api/members/priya/role",
        &priya,
        Some(change(
            "operator",
            json!(["compliance_manager"]),
            "priya-presets",
        )),
    )
    .await;
    assert_eq!(
        (status, refused),
        (StatusCode::CONFLICT, json!({"error":"last_operator"}))
    );
    let presets: Vec<Preset> = sqlx::query_scalar(
        "SELECT presets FROM workspace_members WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(presets, [Preset::Administrator]);
}

/// The migrations up to and including `version`.
fn migrator_through(version: i64) -> Migrator {
    let all = &open_compliance_migrations::MIGRATOR;
    Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: all.ignore_missing,
        locking: all.locking,
        no_tx: all.no_tx,
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_upgrade_keeps_every_operator_able_to_call_every_route_with_their_session() {
    // A schema of its own, migrated to the release before presets.
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let schema = format!("upgrade_{}", &access::random_token().unwrap()[..16]);
    let admin = PgPool::connect(&url).await.unwrap();
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let search_path = search_path.clone();
            Box::pin(async move {
                sqlx::query(&search_path).execute(connection).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    migrator_through(BEFORE_PRESETS).run(&pool).await.unwrap();

    let workspace = access::random_token().unwrap();
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, 'priya', 'operator')",
    )
    .bind(&workspace)
    .execute(&mut *connection)
    .await
    .unwrap();
    let token = access::open_preview_session(&mut connection, &workspace, "priya")
        .await
        .unwrap()
        .unwrap();
    drop(connection);

    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let presets: Vec<Preset> = sqlx::query_scalar(
        "SELECT presets FROM workspace_members WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(presets, UNCHANGED_INTERNAL_MEMBER);

    let mut access_policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access_policy.approval_example = true;
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: access_policy,
        oidc: None,
        github: None,
    };
    let declared: Vec<Declared> = crate::api_routes(&state.access).declared().to_vec();
    let app = crate::app(state, Path::new("unused"));
    let cookie = format!("oc_loopback_session={token}");

    // The session opened before the upgrade still works.
    let (status, session) = call(&app, Method::GET, "/api/session", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["role"], "operator");

    // Every route that admitted an operator before admits an internal member now, and is
    // still open to them.
    let operator_route = |requirement: crate::route_guard::Requirement| {
        requirement
            .admits()
            .is_some_and(|admits| admits.internal != crate::route_guard::Internal::Nobody)
    };
    let mut failures = Vec::new();
    for route in &declared {
        if !operator_route(route.requirement) {
            continue;
        }
        let body = (route.method != Method::GET).then(|| json!({}));
        let path = format!("/api{}", with_parameters(&route.path, "1"));
        let (status, answer) = call(&app, route.method.clone(), &path, &cookie, body).await;
        if status == StatusCode::UNAUTHORIZED
            || (status == StatusCode::FORBIDDEN
                && matches!(
                    answer["error"].as_str(),
                    Some("role_not_allowed" | "document_access_denied")
                ))
        {
            failures.push(format!(
                "{} {}: refused after the upgrade with {status} {answer}",
                route.method, route.path
            ));
        }
    }
    drop(app);
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
