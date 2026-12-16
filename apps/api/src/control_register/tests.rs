use std::{os::unix::fs::PermissionsExt, path::Path};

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

pub(crate) const ORIGIN: &str = "http://127.0.0.1:3000";
const CONTROLS: &str = "/api/controls";

pub(crate) async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    sign_in_for(pool, app, workspace, member, role, None).await
}

/// [`sign_in`] for a reviewer who may read one check.
pub(crate) async fn sign_in_for(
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

pub(crate) async fn call(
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
    let package = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/zip");
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    if package {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn as_older_snapshot(control: &Value) -> Value {
    let mut snapshot = control.clone();
    snapshot["reviewState"] = Value::Null;
    snapshot["freshness"] = Value::Null;
    snapshot["health"] = Value::Null;
    snapshot["latestCheck"] = Value::Null;
    snapshot["sectionCounts"] = Value::Null;
    snapshot["frameworks"] = json!([]);
    snapshot["requirementRefs"] = json!([]);
    snapshot
}

fn without_changes(revision: &Value) -> Value {
    let mut snapshot = revision.clone();
    snapshot.as_object_mut().unwrap().remove("changes");
    snapshot
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_definitions_preserve_scope_current_owner_and_idempotent_requests() {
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
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester] {
        assert_eq!(call(&app, CONTROLS, Some(cookie), None).await, wrong_role);
        assert_eq!(
            call(&app, CONTROLS, Some(cookie), Some(body.clone())).await,
            wrong_role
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

    crate::members::codes::revoke(&pool, &workspace, "accountable")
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_revisions_are_scoped_serialized_and_replay_the_original_snapshot() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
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
    let primary = sign_in(&pool, &app, &workspace, "primary", Role::Operator).await;
    let secondary = sign_in(&pool, &app, &workspace, "secondary", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "old-owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "primary", Role::Operator).await;
    let original = json!({
        "workspaceId":workspace,"memberId":"primary","requestId":"initial",
        "title":"Change approval","objective":"Review releases.",
        "scope":"Proposed service","ownerMemberId":"old-owner","applicability":"excluded",
        "applicabilityRationale":"The service does not release changes yet.",
        "nextReviewOn":"2027-03-01"
    });
    let (status, saved) = call(&app, CONTROLS, Some(&primary), Some(original.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let first = &saved["control"];
    assert_eq!(first["revision"], 1);
    assert_eq!(first["revisedAt"], first["createdAt"]);
    assert_eq!(first["revisedByMemberId"], first["createdByMemberId"]);
    let id = first["id"].as_str().unwrap();
    let path = format!("{CONTROLS}/{id}/revisions");
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(call(&app, &path, Some(&foreign), None).await, hidden);
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, &path, Some(&reviewer), None).await, wrong_role);

    let edit = |actor: &str, request: &str, expected: i32, title: &str| {
        let mut body = original.clone();
        body["memberId"] = json!(actor);
        body["requestId"] = json!(request);
        body["expectedRevision"] = json!(expected);
        body["title"] = json!(title);
        body
    };
    let first_edit = edit("primary", "first-edit", 1, "Primary edit");
    let other_edit = edit("secondary", "other-edit", 1, "Secondary edit");
    let mut stale_actor = other_edit.clone();
    stale_actor["requestId"] = json!("stale-actor");
    assert_eq!(
        call(&app, &path, Some(&primary), Some(stale_actor)).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let mut foreign_edit = first_edit.clone();
    foreign_edit["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(foreign_edit)).await,
        hidden
    );

    let (left, right) = tokio::join!(
        call(&app, &path, Some(&primary), Some(first_edit.clone())),
        call(&app, &path, Some(&secondary), Some(other_edit.clone())),
    );
    let (winner, loser, winning_cookie, winning_body) = if left.0 == StatusCode::CREATED {
        (left, right, &primary, first_edit)
    } else {
        (right, left, &secondary, other_edit)
    };
    assert_eq!(winner.0, StatusCode::CREATED, "{}", winner.1);
    assert_eq!(
        loser,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let second = &winner.1["control"];
    assert_eq!(second["revision"], 2);
    assert_eq!(second["title"], winning_body["title"]);
    assert_eq!(second["revisedByMemberId"], winning_body["memberId"]);
    assert_eq!(second["createdByMemberId"], first["createdByMemberId"]);

    let mut wrong_owner = edit("primary", "bad-owner", 2, "Denied owner change");
    wrong_owner["ownerMemberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &path, Some(&primary), Some(wrong_owner)).await,
        hidden
    );
    let mut latest = edit("primary", "latest-edit", 2, "Production review");
    latest["ownerMemberId"] = json!("secondary");
    latest["applicability"] = json!("applicable");
    latest
        .as_object_mut()
        .unwrap()
        .remove("applicabilityRationale");
    let (status, saved_latest) = call(&app, &path, Some(&primary), Some(latest)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved_latest}");
    let third = &saved_latest["control"];
    assert_eq!(third["revision"], 3);
    assert_eq!(third["ownerMemberId"], "secondary");
    assert!(third["applicabilityRationale"].is_null());
    assert_eq!(
        call(
            &app,
            &path,
            Some(winning_cookie),
            Some(winning_body.clone())
        )
        .await,
        (
            StatusCode::OK,
            json!({"access": winner.1["access"], "control": as_older_snapshot(second)})
        )
    );
    let mut mismatched_revision = winning_body.clone();
    mismatched_revision["expectedRevision"] = json!(3);
    assert_eq!(
        call(&app, &path, Some(winning_cookie), Some(mismatched_revision)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut mismatched_definition = winning_body;
    mismatched_definition["title"] = json!("Different edit");
    assert_eq!(
        call(
            &app,
            &path,
            Some(winning_cookie),
            Some(mismatched_definition)
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(
        call(&app, CONTROLS, Some(&primary), Some(original.clone())).await,
        (
            StatusCode::OK,
            json!({"access": saved["access"], "control": as_older_snapshot(first)})
        )
    );
    let (_, listed) = call(&app, CONTROLS, Some(&primary), None).await;
    assert_eq!(listed["controls"], json!([third]));
    let (_, history) = call(&app, &path, Some(&primary), None).await;
    let history_controls: Vec<Value> = history["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(without_changes)
        .collect();
    assert_eq!(
        history_controls,
        vec![
            third.clone(),
            as_older_snapshot(second),
            as_older_snapshot(first),
        ]
    );
    assert_eq!(history["revisions"][2]["changes"], json!([]));
    assert!(history["nextBefore"].is_null());

    crate::members::codes::revoke(&pool, &workspace, "old-owner")
        .await
        .unwrap();
    let (_, old) = call(&app, &format!("{path}?before=3"), Some(&primary), None).await;
    assert_eq!(old["revisions"][0]["revision"], 2);
    assert_eq!(old["revisions"][0]["ownerMemberId"], "old-owner");
    assert_eq!(old["revisions"][0]["ownerActive"], false);
    assert_eq!(old["revisions"][1]["revision"], 1);
    assert_eq!(old["revisions"][1]["ownerActive"], false);
    let (status, inactive_create) =
        call(&app, CONTROLS, Some(&primary), Some(original.clone())).await;
    assert_eq!(status, StatusCode::OK, "{inactive_create}");
    assert_eq!(
        inactive_create["control"],
        without_changes(&old["revisions"][1])
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&primary),
            Some(edit("primary", "inactive-owner", 3, "Denied"))
        )
        .await,
        hidden
    );
    let (_, empty_page) = call(&app, &format!("{path}?before=1"), Some(&primary), None).await;
    assert_eq!(empty_page["revisions"], json!([]));

    // Fill a page of later revisions without changing the original definition.
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id,control_id,revision,definition,revised_by_member_id,request_id)
         SELECT r.workspace_id, r.control_id, n, r.definition, r.revised_by_member_id, 'fixture-' || n
         FROM program_control_revisions r CROSS JOIN generate_series(4,33) n
         WHERE r.workspace_id=$1 AND r.control_id=$2 AND r.revision=3",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, newest) = call(&app, &path, Some(&primary), None).await;
    assert_eq!(newest["revisions"].as_array().unwrap().len(), 30);
    assert_eq!(newest["revisions"][0]["revision"], 33);
    assert_eq!(newest["nextBefore"], "4");
    let (_, older) = call(
        &app,
        &format!("{path}?before={}", newest["nextBefore"].as_str().unwrap()),
        Some(&primary),
        None,
    )
    .await;
    let older_controls: Vec<Value> = older["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(without_changes)
        .collect();
    assert_eq!(
        older_controls,
        vec![
            as_older_snapshot(third),
            without_changes(&old["revisions"][0]),
            without_changes(&old["revisions"][1]),
        ]
    );
    assert!(older["nextBefore"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_evidence_links_are_scoped_idempotent_and_pin_both_revisions() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah'), ($2, 'operator', 'Foreign Operator'),
                ($2, 'peer', 'Lena Fischer')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();
    let initial_definition = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Change approval","objective":"Review releases.","scope":"Production",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
    });
    let (status, control) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(initial_definition.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let id = control["control"]["id"].as_str().unwrap();
    let path = format!("{CONTROLS}/{id}/evidence-links");
    let check_id = format!("fixture-{}", "a".repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$3,'Original check','Synthetic','fixture/changes','2026-01-01','failed','Fixture'),
                ($1,'unrelated-fixture','Unrelated check','Synthetic','fixture/changes','2026-01-01','failed','Fixture'),
                ($2,$3,'Foreign duplicate','Synthetic','foreign/changes','2026-01-01','passed','Fixture'),
                ($2,'foreign-only','Foreign check','Synthetic','foreign/changes','2026-01-01','passed','Fixture')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_grants (workspace_id,member_id,check_id) VALUES ($1,'reviewer',$2)",
    )
    .bind(&workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    let review_path = format!("/api/checks/{check_id}/review");
    let (status, checked) = call(&app, &review_path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{checked}");
    let original_digest = checked["evidenceRevisionDigest"].as_str().unwrap();
    let request = |expected_revision, check: &str, digest: &str| {
        json!({
            "workspaceId":workspace,"memberId":"operator","expectedRevision":expected_revision,
            "checkId":check,"evidenceRevisionDigest":digest,
        })
    };
    let original_link = request(1, &check_id, original_digest);
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&app, &review_path, Some(&reviewer), None).await.0,
        StatusCode::OK
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, &path, Some(&reviewer), None).await, wrong_role);
    assert_eq!(call(&app, &path, Some(&foreign), None).await, hidden);
    let mut foreign_request = original_link.clone();
    foreign_request["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(foreign_request)).await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&operator),
            Some(request(1, "foreign-only", original_digest))
        )
        .await,
        hidden
    );
    let mut wrong_actor = original_link.clone();
    wrong_actor["memberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(wrong_actor)).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let foreign_origin = Request::post(&path)
        .header(header::ORIGIN, "http://127.0.0.1:3009")
        .header(header::COOKIE, &operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(original_link.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let (left, right) = tokio::join!(
        call(&app, &path, Some(&operator), Some(original_link.clone())),
        call(&app, &path, Some(&operator), Some(original_link.clone())),
    );
    let (created, replayed) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.1);
    assert_eq!(replayed, (StatusCode::OK, created.1.clone()));
    let retained = &created.1["link"];
    assert_eq!(retained["controlRevision"], 1);
    assert_eq!(retained["checkId"], check_id);
    assert_eq!(retained["checkTitle"], "Original check");
    assert_eq!(retained["result"], "failed");
    assert_eq!(retained["checkedAt"], "2026-01-01T00:00:00Z");
    assert_eq!(retained["evidenceRevisionDigest"], original_digest);
    assert_eq!(retained["linkedByMemberId"], "operator");
    assert_eq!(
        retained["linkedBy"],
        json!({"id":"operator","displayName":"Priya Shah","active":true})
    );

    sqlx::query(
        "UPDATE checks SET title='New check', status='passed', checked_at='2026-01-02'
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, reevaluated) = call(&app, &review_path, Some(&operator), None).await;
    let current_digest = reevaluated["evidenceRevisionDigest"].as_str().unwrap();
    assert_ne!(current_digest, original_digest);

    let archived_path = format!("{review_path}/revisions/{original_digest}");
    let (status, receipt) = call(&app, &archived_path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["evidenceRevisionDigest"], original_digest);
    assert_eq!(receipt["evidence"], checked["evidence"]);
    assert_eq!(
        call(&app, &archived_path, Some(&reviewer), None).await,
        hidden
    );
    assert_eq!(
        call(&app, &archived_path, Some(&foreign), None).await,
        hidden
    );
    let unrelated_path =
        format!("/api/checks/unrelated-fixture/review/revisions/{original_digest}");
    assert_eq!(
        call(&app, &unrelated_path, Some(&operator), None).await,
        hidden
    );

    // Retain the new revision without attaching it. The old link must not authorize it.
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         VALUES ($1,$2,$3,$4)",
    )
    .bind(&workspace)
    .bind(&check_id)
    .bind(current_digest)
    .bind(sqlx::types::Json(&reevaluated["evidence"]))
    .execute(&pool)
    .await
    .unwrap();
    let unlinked_path = format!("{review_path}/revisions/{current_digest}");
    assert_eq!(
        call(&app, &unlinked_path, Some(&operator), None).await,
        hidden
    );

    let mut update = initial_definition;
    update["expectedRevision"] = json!(1);
    update["requestId"] = json!("control-edit");
    update["scope"] = json!("Expanded production");
    update["title"] = json!("Updated change approval");
    let revisions = format!("{CONTROLS}/{id}/revisions");
    let (status, updated_control) = call(&app, &revisions, Some(&operator), Some(update)).await;
    assert_eq!(status, StatusCode::CREATED, "{updated_control}");

    assert_eq!(
        call(
            &app,
            &path,
            Some(&operator),
            Some(request(1, &check_id, current_digest))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&operator),
            Some(request(2, &check_id, original_digest))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_revision_changed"})
        )
    );
    assert_eq!(
        call(&app, &path, Some(&operator), Some(original_link)).await,
        (StatusCode::OK, created.1.clone())
    );
    let (status, current) = call(
        &app,
        &path,
        Some(&operator),
        Some(request(2, &check_id, current_digest)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{current}");
    assert_eq!(current["link"]["controlRevision"], 2);
    assert_eq!(current["link"]["checkTitle"], "New check");
    assert_eq!(current["link"]["checkedAt"], "2026-01-02T00:00:00Z");
    assert_eq!(current["link"]["result"], "passed");

    let reverse = format!("{archived_path}/control-links");
    let (status, original) = call(&app, &reverse, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{original}");
    assert_eq!(
        original["links"],
        json!([{
            "id": retained["id"], "controlId": id, "controlRevision": 1, "controlTitle": "Change approval"
        }])
    );
    assert!(original["nextBefore"].is_null());
    let (status, newer) = call(
        &app,
        &format!("{unlinked_path}/control-links"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        newer["links"],
        json!([{
            "id": current["link"]["id"], "controlId": id, "controlRevision": 2, "controlTitle": "Updated change approval"
        }])
    );
    assert_eq!(
        call(&app, &reverse, Some(&reviewer), None).await,
        wrong_role
    );
    assert_eq!(
        call(
            &app,
            &reverse.replace(&check_id, "foreign-only"),
            Some(&operator),
            None
        )
        .await,
        hidden
    );
    for (url, actor) in [
        (reverse.clone(), &foreign),
        (
            reverse.replace(original_digest, &format!("sha256:{}", "0".repeat(64))),
            &operator,
        ),
        (reverse.replace(&check_id, "unrelated-fixture"), &operator),
        (
            format!("{reverse}?before={}", retained["id"].as_str().unwrap()),
            &operator,
        ),
    ] {
        let (status, page) = call(&app, &url, Some(actor), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["links"], json!([]));
        assert!(page["nextBefore"].is_null());
    }
    for url in [
        reverse.replace(original_digest, "invalid"),
        format!("{reverse}?before=-1"),
    ] {
        assert_eq!(
            call(&app, &url, Some(&operator), None).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    let (_, history) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(history["links"], json!([current["link"], retained]));
    let before = current["link"]["id"].as_str().unwrap();
    let (_, older) = call(
        &app,
        &format!("{path}?before={before}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(older["links"], json!([retained]));
    assert!(older["nextBefore"].is_null());
    let (_, control_history) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(
        control_history["revisions"][0]["freshness"]["state"],
        "current"
    );
    assert_eq!(
        control_history["revisions"][0]["health"]["state"],
        "current"
    );
    assert_eq!(
        control_history["revisions"][0]["latestCheck"]["checkId"],
        check_id
    );
    let mut latest_without_derived = without_changes(&control_history["revisions"][0]);
    latest_without_derived["freshness"] = updated_control["control"]["freshness"].clone();
    latest_without_derived["health"] = updated_control["control"]["health"].clone();
    latest_without_derived["latestCheck"] = updated_control["control"]["latestCheck"].clone();
    latest_without_derived["sectionCounts"] = updated_control["control"]["sectionCounts"].clone();
    assert_eq!(latest_without_derived, updated_control["control"]);
    assert_eq!(
        without_changes(&control_history["revisions"][1]),
        as_older_snapshot(&control["control"])
    );
    assert_eq!(control_history["revisions"][1]["changes"], json!([]));

    let retained_evidence: Value = sqlx::query_scalar(
        "SELECT evidence FROM review_evidence_receipts
         WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3",
    )
    .bind(&workspace)
    .bind(&check_id)
    .bind(original_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retained_evidence, checked["evidence"]);
    let (_, review_state) = call(&app, &review_path, Some(&reviewer), None).await;
    assert_eq!(review_state["disposition"], "pending_review");
    assert_eq!(review_state["followUps"], json!([]));

    // A member with no name here is not named from another workspace's profile of the same ID.
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'peer-check','Peer check','Synthetic','fixture/changes','2026-01-03','passed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (_, peer_review) = call(&app, "/api/checks/peer-check/review", Some(&operator), None).await;
    let peer_digest = peer_review["evidenceRevisionDigest"].as_str().unwrap();
    let mut peer_link = request(2, "peer-check", peer_digest);
    peer_link["memberId"] = json!("peer");
    let (status, linked) = call(&app, &path, Some(&peer), Some(peer_link)).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["link"]["linkedByMemberId"], "peer");
    assert_eq!(
        linked["link"]["linkedBy"],
        json!({"id":"peer","displayName":"","active":true})
    );
    let (_, listed) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(listed["links"][0], linked["link"]);
    assert!(!listed.to_string().contains("Lena Fischer"));
    assert!(!listed.to_string().contains("Foreign Operator"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn manual_evidence_is_scoped_metadata_and_replays_its_original_control_revision() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let artifact_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(artifact_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let evidence_store =
        crate::evidence_store::EvidenceStore::open(artifact_dir.path().to_owned()).unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(evidence_store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'visible','Unrelated check','Synthetic','fixture/manual','2025-06-14T00:00:00Z','failed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_grants (workspace_id,member_id,check_id) VALUES ($1,'reviewer','visible')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let definition = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"manual-control",
        "title":"Access certification","objective":"Review privileged access.",
        "scope":"Production","ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-02-01"
    });
    let (status, control) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let id = control["control"]["id"].as_str().unwrap();
    let path = format!("{CONTROLS}/{id}/manual-evidence");
    let body = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"record-1","expectedRevision":1,
        "title":"Custodian report","documentReference":"CUSTODIAN_2025-06.pdf",
        "documentDigest":format!("sha256:{}", "a".repeat(64)),"evidenceOn":"2025-06-14",
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&app, "/api/checks/visible", Some(&reviewer), None)
            .await
            .0,
        StatusCode::OK
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
    }
    for (cookie, actor, ws, refused) in [
        (&reviewer, "reviewer", &workspace, &wrong_role),
        (&tester, "tester", &workspace, &wrong_role),
        (&foreign, "operator", &other_workspace, &hidden),
    ] {
        let mut denied = body.clone();
        denied["memberId"] = json!(actor);
        denied["workspaceId"] = json!(ws);
        assert_eq!(
            call(&app, &path, Some(cookie), Some(denied)).await,
            *refused
        );
    }
    let mut stale_actor = body.clone();
    stale_actor["memberId"] = json!("peer");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(stale_actor)).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    for (field, value) in [
        ("documentReference", json!("bad\nref")),
        (
            "documentDigest",
            json!(format!("sha256:{}", "B".repeat(64))),
        ),
        ("bytes", json!("AA==")),
    ] {
        let mut invalid = body.clone();
        invalid[field] = value;
        assert_eq!(
            call(&app, &path, Some(&operator), Some(invalid)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    let (_, empty) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(empty["evidence"], json!([]));
    assert!(empty["nextBefore"].is_null());

    let (left, right) = tokio::join!(
        call(&app, &path, Some(&operator), Some(body.clone())),
        call(&app, &path, Some(&operator), Some(body.clone())),
    );
    let (created, duplicate) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.1);
    assert_eq!(duplicate, (StatusCode::OK, created.1.clone()));
    let first = &created.1["evidence"];
    assert_eq!(first["controlRevision"], 1);
    assert_eq!(first["evidenceOn"], "2025-06-14");
    assert_eq!(first["documentDigest"], body["documentDigest"]);
    assert_eq!(first["submittedByMemberId"], "operator");
    assert_eq!(
        first["submittedBy"],
        json!({"id":"operator","displayName":"Priya Shah","active":true})
    );
    let recorded = first["recordedAt"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap();
    assert_ne!(
        recorded.date_naive().to_string(),
        first["evidenceOn"].as_str().unwrap()
    );
    assert!(first.get("result").is_none() && first.get("status").is_none());

    let mut edit = definition;
    edit["requestId"] = json!("revise-manual-control");
    edit["expectedRevision"] = json!(1);
    edit["scope"] = json!("Expanded production");
    let revision_path = format!("{CONTROLS}/{id}/revisions");
    let (status, revised) = call(&app, &revision_path, Some(&operator), Some(edit)).await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["control"]["revision"], 2);
    assert_eq!(
        call(&app, &path, Some(&operator), Some(body.clone())).await,
        (StatusCode::OK, created.1.clone())
    );
    let mut changed = body.clone();
    changed["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &path, Some(&operator), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut stale = body.clone();
    stale["requestId"] = json!("stale-revision");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );

    let mut another = body;
    another["memberId"] = json!("peer");
    another["expectedRevision"] = json!(2);
    another["title"] = json!("Second custodian report");
    let (status, second) = call(&app, &path, Some(&peer), Some(another)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["evidence"]["controlRevision"], 2);
    assert_eq!(second["evidence"]["submittedByMemberId"], "peer");
    assert_eq!(
        second["evidence"]["submittedBy"],
        json!({"id":"peer","displayName":"","active":true})
    );
    let (_, history) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(history["evidence"], json!([second["evidence"], first]));
    let cursor = second["evidence"]["id"].as_str().unwrap();
    let (_, older) = call(
        &app,
        &format!("{path}?before={cursor}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(older["evidence"], json!([first]));
    assert!(older["nextBefore"].is_null());
    assert_eq!(call(&app, &path, Some(&reviewer), None).await, wrong_role);

    let (check_count, outcome, grants, automated_links, receipts): (i64, String, i64, i64, i64) =
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM checks WHERE workspace_id=$1),
                    (SELECT status::text FROM checks WHERE workspace_id=$1 AND id='visible'),
                    (SELECT count(*) FROM review_grants WHERE workspace_id=$1),
                    (SELECT count(*) FROM control_evidence_links WHERE workspace_id=$1),
                    (SELECT count(*) FROM review_evidence_receipts WHERE workspace_id=$1)",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (
            check_count,
            outcome.as_str(),
            grants,
            automated_links,
            receipts
        ),
        (1, "failed", 1, 0, 0)
    );
    let objects = artifact_dir.path().join("objects");
    assert!(!objects.exists() || std::fs::read_dir(objects).unwrap().next().is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn manual_evidence_and_submissions_accept_external_url_and_path_references() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let artifact_dir = tempfile::tempdir().unwrap();
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        artifact_dir.path(),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    let (status, control) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "url-ref-control",
            "title": "External reference control", "objective": "Accept external links and folder paths.",
            "scope": "Production", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    let manual_path = format!("{CONTROLS}/{control_id}/manual-evidence");

    let url_ref = "https://sharepoint.example.com/Shared Documents/SOC 2/Q2 Access Review.pdf";
    let folder_ref = "/Compliance/2026 Q2/Access Reviews/export v1.pdf";
    for (req_id, raw_ref, expected_ref) in [
        ("url-manual", format!("  {url_ref}  "), url_ref),
        ("folder-manual", folder_ref.to_owned(), folder_ref),
        ("max-manual", "x".repeat(160), &"x".repeat(160)),
    ] {
        let (code, body) = call(
            &app,
            &manual_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": req_id,
                "expectedRevision": 1, "title": "Access review", "documentReference": raw_ref,
                "documentDigest": digest, "evidenceOn": "2026-03-01"
            })),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{req_id}: {body}");
        assert_eq!(body["evidence"]["documentReference"], expected_ref);
    }

    for (req_id, bad_ref) in [
        ("blank-ref", "   ".to_owned()),
        ("newline-ref", "https://example.com/a\nb".to_owned()),
        ("tab-ref", "folder\tfile.pdf".to_owned()),
        ("too-long-ref", "a".repeat(161)),
    ] {
        let (code, body) = call(
            &app,
            &manual_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": req_id,
                "expectedRevision": 1, "title": "Invalid reference", "documentReference": bad_ref,
                "documentDigest": digest, "evidenceOn": "2026-03-01"
            })),
        )
        .await;
        assert_eq!(
            (code, body),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{req_id}"
        );
    }

    // Submit evidence with a URL containing slashes and spaces, then accept it into control_manual_evidence.
    let (code, created_req) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "url-submit-req",
            "expectedRevision": 1, "assigneeMemberId": "operator",
            "prompt": "Link the shared review folder.", "dueOn": "2027-01-15"
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{created_req}");
    let request_id = created_req["request"]["id"].as_str().unwrap();

    let (bad_submit, bad_body) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests/{request_id}/submit"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "bad-submit-ref",
            "submission": {
                "kind": "record", "title": "Bad control char",
                "documentReference": "https://example.com/bad\r\npath.pdf",
                "documentDigest": digest, "evidenceOn": "2026-03-01"
            }
        })),
    )
    .await;
    assert_eq!(
        (bad_submit, bad_body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    let (submit_code, submitted) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests/{request_id}/submit"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "url-submit-ok",
            "submission": {
                "kind": "record", "title": "Shared Drive review",
                "documentReference": format!(" {url_ref} "),
                "documentDigest": digest, "evidenceOn": "2026-03-01"
            }
        })),
    )
    .await;
    assert_eq!(submit_code, StatusCode::CREATED, "{submitted}");
    assert_eq!(
        submitted["request"]["submission"]["evidence"]["documentReference"],
        url_ref
    );

    let (review_code, reviewed) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests/{request_id}/review"),
        Some(&reviewer),
        Some(json!({
            "workspaceId": workspace, "memberId": "peer", "requestId": "url-review-ok",
            "attempt": 1, "review": { "kind": "accepted", "reason": "Verified external location." }
        })),
    )
    .await;
    assert_eq!(review_code, StatusCode::CREATED, "{reviewed}");
    assert_eq!(
        reviewed["request"]["submission"]["evidence"]["documentReference"],
        url_ref
    );

    // Optional checksum (Option B): absent or null checksum is accepted on manual evidence and
    // external-reference submissions, while a malformed checksum is still rejected with 400.
    for (req_id, payload_digest) in [("absent-digest", None), ("null-digest", Some(Value::Null))] {
        let mut body = json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": req_id,
            "expectedRevision": 1, "title": "Cloud drive review",
            "documentReference": url_ref, "evidenceOn": "2026-03-01"
        });
        if let Some(value) = payload_digest {
            body["documentDigest"] = value;
        }
        let (code, created) = call(&app, &manual_path, Some(&operator), Some(body.clone())).await;
        assert_eq!(code, StatusCode::CREATED, "{req_id}: {created}");
        assert_eq!(created["evidence"]["documentDigest"], Value::Null);
        let (retry_code, retried) = call(&app, &manual_path, Some(&operator), Some(body)).await;
        assert_eq!(retry_code, StatusCode::OK, "{req_id} retry: {retried}");
        assert_eq!(retried["evidence"]["id"], created["evidence"]["id"]);
    }

    for (req_id, bad_digest) in [
        ("empty-digest", ""),
        ("prefix-only-digest", "sha256:"),
        ("short-digest", "sha256:abcd"),
        ("uppercase-digest", &format!("sha256:{}", "A".repeat(64))),
        ("no-prefix-digest", &"a".repeat(64)),
    ] {
        let (code, body) = call(
            &app,
            &manual_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": req_id,
                "expectedRevision": 1, "title": "Bad checksum",
                "documentReference": url_ref, "documentDigest": bad_digest,
                "evidenceOn": "2026-03-01"
            })),
        )
        .await;
        assert_eq!(
            (code, body),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{req_id}"
        );
    }

    let (code, req_no_digest_body) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "no-digest-req",
            "expectedRevision": 1, "assigneeMemberId": "operator",
            "prompt": "Link the cloud sheet without a local hash.", "dueOn": "2027-01-20"
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{req_no_digest_body}");
    let no_digest_req_id = req_no_digest_body["request"]["id"].as_str().unwrap();

    let (bad_sub_code, bad_sub_body) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests/{no_digest_req_id}/submit"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "bad-sub-digest",
            "submission": {
                "kind": "record", "title": "Bad digest submission",
                "documentReference": url_ref, "documentDigest": "sha256:not64hex",
                "evidenceOn": "2026-03-01"
            }
        })),
    )
    .await;
    assert_eq!(
        (bad_sub_code, bad_sub_body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    let (ok_sub_code, ok_sub) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests/{no_digest_req_id}/submit"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ok-sub-no-digest",
            "submission": {
                "kind": "record", "title": "Cloud sheet submission",
                "documentReference": url_ref, "evidenceOn": "2026-03-01"
            }
        })),
    )
    .await;
    assert_eq!(ok_sub_code, StatusCode::CREATED, "{ok_sub}");
    assert_eq!(
        ok_sub["request"]["submission"]["evidence"]["documentDigest"],
        Value::Null
    );

    let (accept_code, accepted) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/evidence-requests/{no_digest_req_id}/review"),
        Some(&reviewer),
        Some(json!({
            "workspaceId": workspace, "memberId": "peer", "requestId": "accept-no-digest",
            "attempt": 1, "review": { "kind": "accepted", "reason": "Verified cloud sheet." }
        })),
    )
    .await;
    assert_eq!(accept_code, StatusCode::CREATED, "{accepted}");
    let accepted_evidence_id = accepted["request"]["submission"]["manualEvidenceId"]
        .as_str()
        .unwrap();
    let (list_code, listed) = call(&app, &manual_path, Some(&operator), None).await;
    assert_eq!(list_code, StatusCode::OK, "{listed}");
    let accepted_record = listed["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == accepted_evidence_id)
        .unwrap();
    assert_eq!(accepted_record["documentReference"], url_ref);
    assert_eq!(accepted_record["documentDigest"], Value::Null);
}

mod activity;

mod framework_references;

mod program_scope;

mod program_risks;

mod program_risk_revisions;

mod risk_treatment_controls;

mod risk_acceptance;

mod risk_closure;

mod applicability_statements;

mod applicability_statement_export;

mod evidence_requests;

mod evidence_request_review;

mod member_evidence_requests;

mod policies;

mod policy_acknowledgements;

mod policy_distribution;

mod policy_files;

mod needs_attention;

mod policy_governance;

mod overdue_readiness;

mod scoped_readiness;

mod prowler;

mod program_scope_periods;

mod bulk_owner;
mod control_reviews;
mod evidence_register;
mod evidence_schedule;
mod evidence_type;
mod health_and_retirement;
mod iso27001_isms;
mod people_in_links;
mod policy_links;
mod policy_templates;
mod program_profile;
mod register_and_history;
mod responsibilities;
