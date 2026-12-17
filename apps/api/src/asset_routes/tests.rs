use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, Utc};
use open_compliance_connectors::{
    asset_inventory::{self, Kind, Observed, Source},
    connector_contract::Provider,
};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

const ASSETS: &str = "/api/assets";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn router(pool: &PgPool) -> Router {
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

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sync(pool: &PgPool, workspace: &str, repositories: &[(&str, &str)]) {
    let listing: Vec<Observed> = repositories
        .iter()
        .map(|(id, name)| Observed {
            provider_id: (*id).into(),
            name: (*name).into(),
            details: Map::new(),
        })
        .collect();
    let mut tx = pool.begin().await.unwrap();
    asset_inventory::reconcile(
        &mut tx,
        workspace,
        Source {
            provider: Provider::Github,
            source: "77",
            kind: Kind::Repository,
        },
        Utc::now(),
        Some(&listing),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn names(list: &Value) -> Vec<&str> {
    list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn members_decide_owner_scope_and_review_and_only_program_roles_read_assets() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "omar", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "rae", Role::Reviewer).await;
    let participant = sign_in(&pool, &app, &workspace, "sam", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "fay", Role::Operator).await;

    sync(
        &pool,
        &workspace,
        &[("1", "northwind/api"), ("2", "northwind/web")],
    )
    .await;
    let (status, list) = call(&app, ASSETS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(names(&list), vec!["northwind/api", "northwind/web"]);
    assert_eq!(list["counts"]["repositories"], 2);
    assert_eq!(list["counts"]["unowned"], 2);
    assert_eq!(list["counts"]["unscoped"], 2);
    assert_eq!(list["syncs"][0]["complete"], true);
    let api = list["assets"][0]["id"].as_str().unwrap().to_owned();
    assert!(list["assets"][0]["owner"].is_null());

    // Reviewers and participants are refused; another workspace's asset reads as missing.
    for cookie in [&reviewer, &participant] {
        let (status, body) = call(&app, ASSETS, Some(cookie), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, missing) = call(&app, &format!("{ASSETS}/999999999"), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, foreign_read) = call(&app, &format!("{ASSETS}/{api}"), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_read, missing);

    // Assigning an owner and classification tags to a repository is recorded in its history;
    // the scope entry is for the manual system below.
    let (status, scope) = call(
        &app,
        "/api/program/scope",
        Some(&operator),
        Some(
            json!({"workspaceId": workspace, "memberId": "priya", "requestId": "scope-1",
            "kind": "system", "name": "Checkout", "description": "Synthetic checkout system"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope}");
    let scope_id = scope["entry"]["id"].as_str().unwrap().to_owned();
    let (status, updated) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"ownerMemberId": "omar", "classification": ["Production", "production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["asset"]["owner"]["id"], "omar");
    assert_eq!(updated["asset"]["classification"], json!(["production"]));
    let events: Vec<&str> = updated["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert!(events.contains(&"owner_assigned"), "{events:?}");
    assert!(events.contains(&"classified"), "{events:?}");
    assert_eq!(events.last(), Some(&"appeared"));
    let owner_event = updated["history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["event"] == "owner_assigned")
        .unwrap();
    assert_eq!(owner_event["member"]["id"], "priya");

    // An owner outside the workspace, or a description on a provider asset, is refused.
    let (status, _) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"ownerMemberId": "fay", "classification": []}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"classification": [], "description": "Not for a repository"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A manual system past its review date is listed as due, and a retry records it once.
    let yesterday = Utc::now().date_naive() - Days::new(1);
    let manual = json!({"requestId": "system-1", "name": "Payroll spreadsheet",
        "description": "Kept by finance", "classification": ["confidential"],
        "reviewDueOn": yesterday.to_string()});
    let (status, recorded) = call(&app, ASSETS, Some(&operator), Some(manual.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let (status, again) = call(&app, ASSETS, Some(&operator), Some(manual)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(recorded["asset"]["id"], again["asset"]["id"]);
    assert_eq!(recorded["asset"]["kind"], "system");

    // A scope entry assigned to a manual system is recorded in its history.
    let system = recorded["asset"]["id"].as_str().unwrap().to_owned();
    let (status, scoped) = put(
        &app,
        &format!("{ASSETS}/{system}"),
        &operator,
        json!({"scopeEntryId": scope_id, "classification": ["confidential"],
            "description": "Kept by finance", "reviewDueOn": yesterday.to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scoped}");
    assert_eq!(scoped["asset"]["scopeEntry"]["name"], "Checkout");
    assert_eq!(scoped["history"][0]["event"], "scope_assigned", "{scoped}");
    let (status, due) = call(
        &app,
        &format!("{ASSETS}?attention=review_due"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{due}");
    assert_eq!(names(&due), vec!["Payroll spreadsheet"]);
    assert_eq!(due["counts"]["reviewDue"], 1);
    assert_eq!(due["assets"][0]["reviewOverdue"], true);

    // A retired asset stays retired when a sync lists it again.
    let web = list["assets"][1]["id"].as_str().unwrap().to_owned();
    let (status, retired) = call(
        &app,
        &format!("{ASSETS}/{web}/retire"),
        Some(&operator),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    assert_eq!(retired["asset"]["state"], "retired");
    assert_eq!(retired["asset"]["reviewOverdue"], false);
    sync(
        &pool,
        &workspace,
        &[("1", "northwind/api"), ("2", "northwind/web")],
    )
    .await;
    let (_, after) = call(&app, &format!("{ASSETS}/{web}"), Some(&operator), None).await;
    assert_eq!(after["asset"]["state"], "retired");
    let (status, refused) = put(
        &app,
        &format!("{ASSETS}/{web}"),
        &operator,
        json!({"classification": []}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");

    let mut tx = pool.begin().await.unwrap();
    let source = Source {
        provider: Provider::Aws,
        source: "210987654321/eu-central-1/S3",
        kind: Kind::System,
    };
    let now = Utc::now();
    let mut bucket = Observed {
        provider_id: "arn:aws:s3:::example-archive".into(),
        name: "example-archive".into(),
        details: Map::new(),
    };
    for days in [0, 1] {
        bucket
            .details
            .insert("ownerTag".into(), json!(format!("team-{days}")));
        bucket
            .details
            .insert("tags".into(), json!([format!("Project=example-{days}")]));
        asset_inventory::reconcile(
            &mut tx,
            &workspace,
            source,
            now + Days::new(days),
            Some(std::slice::from_ref(&bucket)),
        )
        .await
        .unwrap();
    }
    // A tag-only refresh updates the record without leaving an empty history event.
    // A later change to a visible detail still records both stripped snapshots.
    bucket
        .details
        .insert("resourceId".into(), json!("example-archive"));
    asset_inventory::reconcile(
        &mut tx,
        &workspace,
        source,
        now + Days::new(2),
        Some(std::slice::from_ref(&bucket)),
    )
    .await
    .unwrap();
    for (days, listing) in [(3, None), (4, Some(&[][..])), (40, Some(&[][..]))] {
        asset_inventory::reconcile(&mut tx, &workspace, source, now + Days::new(days), listing)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let path = format!("{ASSETS}?source=aws");
    let (_, aws) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(names(&aws), vec!["example-archive"]);
    assert_eq!(aws["assets"][0]["state"], "not_seen");
    assert!(aws["assets"][0]["details"].get("tags").is_none());
    let id = aws["assets"][0]["id"].as_str().unwrap();
    let (_, detail) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(
        detail["asset"]["details"]["tags"],
        json!(["Project=example-1"])
    );
    assert!(!detail["history"].to_string().contains("Project=example-"));
    assert_eq!(detail["history"].as_array().unwrap().len(), 3);
    let change = &detail["history"][1];
    assert_eq!(change["event"], "changed");
    assert_eq!(change["before"]["details"], json!({}));
    assert_eq!(
        change["after"]["details"],
        json!({"resourceId": "example-archive"})
    );
    let (_, other) = call(&app, &path, Some(&foreign), None).await;
    assert_eq!(other["matching"], 0);
    let (status, hidden) = call(&app, &format!("{ASSETS}/{id}"), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(hidden, missing);
}

async fn scope_entry(app: &Router, workspace: &str, cookie: &str, name: &str) -> String {
    let (status, scope) = call(
        app,
        "/api/program/scope",
        Some(cookie),
        Some(json!({"workspaceId": workspace, "memberId": "priya",
            "requestId": format!("scope-{}", name.to_lowercase()),
            "kind": "system", "name": name, "description": "Synthetic system"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope}");
    scope["entry"]["id"].as_str().unwrap().to_owned()
}

/// Records a decision on the GitHub repositories screen for repository `id` of installation 77.
async fn github_decision(
    pool: &PgPool,
    workspace: &str,
    id: &str,
    name: &str,
    decision: Option<&str>,
    scope_entry: Option<&str>,
    reason: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible, decision,
              scope_entry_id, reason, decided_name, decided_by_member_id, decided_at)
         VALUES ($1, 77, $2::numeric, $3, true, $4, $5::bigint, $6,
                 CASE WHEN $4::text IS NULL THEN NULL ELSE $3 END,
                 CASE WHEN $4::text IS NULL THEN NULL ELSE 'priya' END,
                 CASE WHEN $4::text IS NULL THEN NULL ELSE statement_timestamp() END)",
    )
    .bind(workspace)
    .bind(id)
    .bind(name)
    .bind(decision)
    .bind(scope_entry)
    .bind(reason)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_repositories_keep_the_scope_the_github_repositories_screen_decided() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "omar", Role::Operator).await;
    let checkout = scope_entry(&app, &workspace, &operator, "Checkout").await;
    let marketing = scope_entry(&app, &workspace, &operator, "Marketing").await;

    // On the GitHub screen, api went into Checkout and legacy out of scope; web is undecided.
    github_decision(
        &pool,
        &workspace,
        "1",
        "northwind/api",
        Some("selected"),
        Some(&checkout),
        None,
    )
    .await;
    github_decision(
        &pool,
        &workspace,
        "2",
        "northwind/legacy",
        Some("out_of_scope"),
        None,
        Some("Archived prototype"),
    )
    .await;
    github_decision(&pool, &workspace, "3", "northwind/web", None, None, None).await;
    sync(
        &pool,
        &workspace,
        &[
            ("1", "northwind/api"),
            ("2", "northwind/legacy"),
            ("3", "northwind/web"),
        ],
    )
    .await;

    // Only the undecided repository needs a scope decision.
    let (status, unscoped) = call(
        &app,
        &format!("{ASSETS}?attention=unscoped"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unscoped}");
    assert_eq!(names(&unscoped), vec!["northwind/web"]);
    assert_eq!(unscoped["counts"]["unscoped"], 1);
    let (_, list) = call(&app, ASSETS, Some(&operator), None).await;
    let id = |name: &str| {
        list["assets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|asset| asset["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (api, legacy, web) = (
        id("northwind/api"),
        id("northwind/legacy"),
        id("northwind/web"),
    );
    let (_, read) = call(&app, &format!("{ASSETS}/{api}"), Some(&operator), None).await;
    assert_eq!(read["asset"]["scopeEntry"]["name"], "Checkout", "{read}");
    assert_eq!(read["asset"]["connectorScope"]["decision"], "selected");
    let (_, read) = call(&app, &format!("{ASSETS}/{legacy}"), Some(&operator), None).await;
    assert!(read["asset"]["scopeEntry"].is_null(), "{read}");
    assert_eq!(
        read["asset"]["connectorScope"],
        json!({"decision": "out_of_scope", "reason": "Archived prototype"})
    );
    let (_, read) = call(&app, &format!("{ASSETS}/{web}"), Some(&operator), None).await;
    assert!(read["asset"]["connectorScope"].is_null(), "{read}");

    // The inventory makes no second scope decision for a repository, decided or not.
    for (asset, scope) in [
        (&api, json!(marketing)),
        (&api, Value::Null),
        (&legacy, json!(checkout)),
        (&web, json!(checkout)),
    ] {
        let (status, refused) = put(
            &app,
            &format!("{ASSETS}/{asset}"),
            &operator,
            json!({"scopeEntryId": scope, "classification": []}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(
            refused["error"],
            "connector_scope_set_by_repository_selection"
        );
    }

    // Sending the decided scope entry back changes only what the inventory decides.
    let (status, updated) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"ownerMemberId": "omar", "scopeEntryId": checkout, "classification": ["production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["asset"]["owner"]["id"], "omar");
    assert_eq!(updated["asset"]["scopeEntry"]["name"], "Checkout");
    let events: Vec<&str> = updated["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert!(!events.contains(&"scope_assigned"), "{events:?}");

    // A new decision on the GitHub screen is what the inventory shows next.
    sqlx::query(
        "UPDATE github_repositories SET scope_entry_id = $2::bigint
         WHERE workspace_id = $1 AND repository_id = 1",
    )
    .bind(&workspace)
    .bind(&marketing)
    .execute(&pool)
    .await
    .unwrap();
    let (_, read) = call(&app, &format!("{ASSETS}/{api}"), Some(&operator), None).await;
    assert_eq!(read["asset"]["scopeEntry"]["name"], "Marketing", "{read}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_owner_who_left_stays_until_an_update_changes_the_owner() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "omar", Role::Operator).await;
    sync(&pool, &workspace, &[("1", "northwind/api")]).await;
    let (_, list) = call(&app, ASSETS, Some(&operator), None).await;
    let api = list["assets"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("{ASSETS}/{api}");
    let (status, owned) = put(
        &app,
        &path,
        &operator,
        json!({"ownerMemberId": "omar", "classification": []}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owned}");

    // Omar leaves the workspace.
    let (status, deactivated) = call(
        &app,
        "/api/members/omar/deactivate",
        Some(&operator),
        Some(json!({"workspaceId": workspace, "memberId": "priya", "requestId": "omar-leaves"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deactivated}");
    let (_, read) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(read["asset"]["owner"]["id"], "omar", "{read}");
    assert_eq!(read["asset"]["owner"]["active"], false, "{read}");

    // Classifying the repository keeps him as its owner.
    let (status, classified) = put(
        &app,
        &path,
        &operator,
        json!({"ownerMemberId": "omar", "classification": ["production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{classified}");
    assert_eq!(classified["asset"]["owner"]["id"], "omar");
    assert_eq!(classified["asset"]["classification"], json!(["production"]));

    // Once someone clears the owner, he cannot be chosen again.
    let (status, cleared) = put(
        &app,
        &path,
        &operator,
        json!({"classification": ["production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["asset"]["owner"].is_null(), "{cleared}");
    let (status, _) = put(
        &app,
        &path,
        &operator,
        json!({"ownerMemberId": "omar", "classification": ["production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
