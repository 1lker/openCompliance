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

    // Assigning an owner and a scope entry is recorded in the asset's history.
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
        json!({"ownerMemberId": "omar", "scopeEntryId": scope_id, "classification": ["Production", "production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["asset"]["owner"]["id"], "omar");
    assert_eq!(updated["asset"]["scopeEntry"]["name"], "Checkout");
    assert_eq!(updated["asset"]["classification"], json!(["production"]));
    let events: Vec<&str> = updated["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert!(events.contains(&"owner_assigned"), "{events:?}");
    assert!(events.contains(&"scope_assigned"), "{events:?}");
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
    assert_eq!(status, StatusCode::OK, "{recorded}");
    let (status, again) = call(&app, ASSETS, Some(&operator), Some(manual)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(recorded["asset"]["id"], again["asset"]["id"]);
    assert_eq!(recorded["asset"]["kind"], "system");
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
}
