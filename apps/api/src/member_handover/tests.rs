use std::path::Path;

use axum::{Router, http::StatusCode};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, call, sign_in},
    my_work::tests::seed,
};

const LEAVER: &str = "lena-leaver";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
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

async fn today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn set_presets(pool: &PgPool, workspace: &str, member: &str, presets: &[Preset]) {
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

fn member_ids(page: &Value) -> Vec<&str> {
    page["memberIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect()
}

async fn control_owner(pool: &PgPool, workspace: &str, control: i64) -> String {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT definition->>'ownerMemberId' FROM ({}) current WHERE current.id = $2",
        crate::control_register::current_control_definitions()
    )))
    .bind(workspace)
    .bind(control)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_picks_owners_who_may_own_each_kind_and_a_refused_member_change_moves_nothing()
 {
    let pool = pool().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let day = today(&pool).await.checked_add_days(Days::new(5)).unwrap();

    // Ada holds only Administrator, so she is the workspace's one administrator, owns no controls
    // and may not search the assignment picker.
    let ada = sign_in(&pool, &app, &workspace, "ada-admin", Role::Operator).await;
    set_presets(&pool, &workspace, "ada-admin", &[Preset::Administrator]).await;
    for (member, presets) in [
        (LEAVER, Preset::ControlOwner),
        ("marcus-owner", Preset::ComplianceManager),
        ("noah-leaver", Preset::ControlOwner),
        ("omar-owner", Preset::ComplianceManager),
    ] {
        sign_in(&pool, &app, &workspace, member, Role::Operator).await;
        set_presets(&pool, &workspace, member, &[presets]).await;
    }
    sign_in(
        &pool,
        &app,
        &workspace,
        "sofia-participant",
        Role::Participant,
    )
    .await;
    sign_in(&pool, &app, &other, "foreign-op", Role::Operator).await;
    let (status, body) = call(
        &app,
        &format!("/api/workspace/members?workspaceId={workspace}&memberId=ada-admin&role=operator"),
        Some(&ada),
        None,
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
    );

    // The members who may take over each kind, by the rule the handover applies.
    let owners =
        |kind: &str, rest: &str| format!("/api/members/{LEAVER}/handover-owners?kind={kind}{rest}");
    let (status, page) = call(&app, &owners("control", ""), Some(&ada), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        member_ids(&page),
        [LEAVER, "marcus-owner", "noah-leaver", "omar-owner"]
    );
    assert_eq!(page["members"][1]["role"], "operator");
    assert_eq!(page["nextAfter"], Value::Null);
    let (_, page) = call(&app, &owners("risk", ""), Some(&ada), None).await;
    assert!(member_ids(&page).contains(&"ada-admin"));
    assert!(!member_ids(&page).contains(&"sofia-participant"));
    let (_, page) = call(&app, &owners("evidence_request", ""), Some(&ada), None).await;
    assert!(member_ids(&page).contains(&"sofia-participant"));
    assert!(!member_ids(&page).contains(&"ada-admin"));
    let (_, page) = call(&app, &owners("control", "&prefix=mar"), Some(&ada), None).await;
    assert_eq!(member_ids(&page), ["marcus-owner"]);
    for bad in [
        format!("/api/members/{LEAVER}/handover-owners"),
        owners("vendor", ""),
        owners("control", "&after=Not%20an%20id"),
    ] {
        let (status, body) = call(&app, &bad, Some(&ada), None).await;
        assert_eq!(
            (status, body),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }
    let foreign = call(
        &app,
        "/api/members/foreign-op/handover-owners?kind=control",
        Some(&ada),
        None,
    )
    .await;
    let missing = call(
        &app,
        "/api/members/nobody-here/handover-owners?kind=control",
        Some(&ada),
        None,
    )
    .await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign, missing);

    let handover_by_ada = |member: &str, request: &str, assignments: Value, change: Value| {
        let mut body = json!({
            "workspaceId": workspace, "memberId": "ada-admin", "requestId": request,
            "reason": "Leaving the company", "assignments": assignments,
        });
        if !change.is_null() {
            body["memberChange"] = change;
        }
        (format!("/api/members/{member}/handover"), body)
    };

    // A new owner deactivated after being chosen: their items stay, named with the reason, the
    // rest moves, and an exact retry answers the same instead of failing again.
    let control = seed::control(&pool, &workspace, LEAVER, "Access reviews", day).await;
    let risk = seed::risk(&pool, &workspace, LEAVER, "Supplier outage").await;
    // What a handover does not move is counted: open and theirs only, and nobody else's.
    for (owner, outcome) in [
        (LEAVER, None),
        (LEAVER, Some("done")),
        ("marcus-owner", None),
    ] {
        sqlx::query(
            "INSERT INTO ad_hoc_tasks (workspace_id, title, owner_member_id, due_on, repeat, created_by,
                                       request_id, outcome, closed_by, closed_at)
             VALUES ($1, 'Renew the badge printer lease', $2, $3, 'none', 'ada-admin', $4, $5,
                     CASE WHEN $5 IS NULL THEN NULL ELSE 'ada-admin' END,
                     CASE WHEN $5 IS NULL THEN NULL ELSE now() END)",
        )
        .bind(&workspace)
        .bind(owner)
        .bind(day)
        .bind(format!("task-{owner}-{}", outcome.unwrap_or("open")))
        .bind(outcome)
        .execute(&pool)
        .await
        .unwrap();
    }
    let owned = format!("/api/members/{LEAVER}/owned-work");
    let (status, work) = call(&app, &owned, Some(&ada), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert_eq!(work["otherWork"], json!([{"kind": "task", "total": 1}]));
    let (status, _) = call(
        &app,
        "/api/members/omar-owner/deactivate",
        Some(&ada),
        Some(json!({"workspaceId": workspace, "memberId": "ada-admin", "requestId": "deactivate-omar"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (path, body) = handover_by_ada(
        LEAVER,
        "handover-left",
        json!([
            {"kind": "control", "ownerMemberId": "omar-owner"},
            {"kind": "risk", "ownerMemberId": "marcus-owner"},
        ]),
        Value::Null,
    );
    let (status, first) = call(&app, &path, Some(&ada), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(
        first["skipped"],
        json!([{"kind": "control", "id": control.to_string(), "ownerMemberId": "omar-owner", "reason": "owner_deactivated"}])
    );
    assert_eq!(
        first["handedOver"],
        json!([{"kind": "risk", "id": risk.to_string(), "ownerMemberId": "marcus-owner"}])
    );
    assert_eq!(first["member"], Value::Null);
    let (status, again) = call(&app, &path, Some(&ada), Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (&again["handedOver"], &again["skipped"]),
        (&first["handedOver"], &first["skipped"])
    );
    assert_eq!(control_owner(&pool, &workspace, control).await, LEAVER);
    let (_, page) = call(&app, &owners("control", ""), Some(&ada), None).await;
    assert!(!member_ids(&page).contains(&"omar-owner"));

    // The last administrator may not demote herself: the handover before the change moves nothing.
    let own = seed::control(&pool, &workspace, "ada-admin", "Ada's control", day).await;
    let (path, body) = handover_by_ada(
        "ada-admin",
        "handover-demote",
        json!([{"kind": "control", "ownerMemberId": "marcus-owner"}]),
        json!({"action": "change_role", "role": "participant"}),
    );
    let (status, refused) = call(&app, &path, Some(&ada), Some(body)).await;
    assert_eq!(
        (status, refused),
        (StatusCode::CONFLICT, json!({"error": "last_operator"}))
    );
    assert_eq!(control_owner(&pool, &workspace, own).await, "ada-admin");
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM member_handovers WHERE workspace_id = $1 AND request_id = $2",
    )
    .bind(&workspace)
    .bind("handover-demote")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0);

    // With an item skipped the role change waits, and what could move still moves.
    let noah_control = seed::control(&pool, &workspace, "noah-leaver", "Backups", day).await;
    let noah_risk = seed::risk(&pool, &workspace, "noah-leaver", "Key person").await;
    let (path, body) = handover_by_ada(
        "noah-leaver",
        "handover-noah",
        json!([
            {"kind": "control", "ownerMemberId": "sofia-participant"},
            {"kind": "risk", "ownerMemberId": "marcus-owner"},
        ]),
        json!({"action": "change_role", "role": "participant"}),
    );
    let (status, waited) = call(&app, &path, Some(&ada), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{waited}");
    assert_eq!(waited["skipped"][0]["id"], noah_control.to_string());
    assert_eq!(waited["skipped"][0]["reason"], "owner_not_allowed");
    assert_eq!(waited["handedOver"][0]["id"], noah_risk.to_string());
    assert_eq!(waited["member"], Value::Null);
    let role: Role = sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("noah-leaver")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(role, Role::Operator);

    // Handover and deactivation in one transaction; an exact retry answers the member again.
    let (path, body) = handover_by_ada(
        LEAVER,
        "handover-deactivate",
        json!([{"kind": "control", "ownerMemberId": "marcus-owner"}]),
        json!({"action": "deactivate"}),
    );
    let (status, done) = call(&app, &path, Some(&ada), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{done}");
    assert_eq!(
        done["handedOver"],
        json!([{"kind": "control", "id": control.to_string(), "ownerMemberId": "marcus-owner"}])
    );
    assert_eq!(done["member"]["memberId"], LEAVER);
    assert_eq!(done["member"]["role"], Value::Null);
    assert!(done["member"]["deactivatedAt"].is_string());
    assert_eq!(
        control_owner(&pool, &workspace, control).await,
        "marcus-owner"
    );
    let revoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = $2 AND kind = 'access_revoked'",
    )
    .bind(&workspace)
    .bind(LEAVER)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked, 1);
    let (status, replayed) = call(&app, &path, Some(&ada), Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["member"]["memberId"], LEAVER);
    assert_eq!(replayed["handedOver"], done["handedOver"]);
}
