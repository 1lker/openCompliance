use std::{path::Path, time::Duration};

use axum::{Router, http::StatusCode};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use tokio::task::JoinHandle;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, call, sign_in},
    my_work::tests::seed,
};

const LEAVER: &str = "lena-leaver";
const HANDOVER: &str = "/api/members/lena-leaver/handover";
const OWNED: &str = "/api/members/lena-leaver/owned-work";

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

async fn remediation(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    owner: &str,
    due_on: NaiveDate,
) -> i64 {
    seed::connector_run(pool, workspace, check_id, check_id, "2026-11-28T09:00:00Z").await;
    sqlx::query_scalar(
        "INSERT INTO remediation_tasks
            (workspace_id,source_kind,source_id,failure_check_id,first_failure_check_id,
             owner_member_id,opened_by,assigned_by,severity,default_due_on,due_on)
         VALUES ($1,'connector_check',connector_check_subject($1,$2),$2,$2,$3,$3,$3,'high',$4,$4)
         RETURNING id",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(owner)
    .bind(due_on)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn group<'a>(body: &'a Value, kind: &str) -> &'a Value {
    body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["kind"] == kind)
        .unwrap()
}

fn ids(group: &Value) -> Vec<String> {
    group["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

fn handover(workspace: &str, request: &str, assignments: Value) -> Value {
    json!({
        "workspaceId": workspace, "memberId": "priya-admin", "requestId": request,
        "reason": "Leaving the company", "assignments": assignments,
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_leavers_owned_work_is_listed_and_handed_over_once_to_owners_who_may_own_it() {
    let pool = pool().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let day = today(&pool).await.checked_add_days(Days::new(5)).unwrap();

    let admin = sign_in(&pool, &app, &workspace, "priya-admin", Role::Operator).await;
    sign_in(&pool, &app, &workspace, LEAVER, Role::Operator).await;
    let manager = sign_in(&pool, &app, &workspace, "marcus-owner", Role::Operator).await;
    set_presets(
        &pool,
        &workspace,
        "marcus-owner",
        &[Preset::ComplianceManager],
    )
    .await;
    sign_in(
        &pool,
        &app,
        &workspace,
        "sofia-participant",
        Role::Participant,
    )
    .await;
    sign_in(&pool, &app, &other, "foreign-op", Role::Operator).await;

    let controls = [
        seed::control(&pool, &workspace, LEAVER, "Access reviews", day).await,
        seed::control(&pool, &workspace, LEAVER, "Backups", day).await,
        seed::control(&pool, &workspace, LEAVER, "Change approval", day).await,
    ];
    let kept = seed::control(&pool, &workspace, "priya-admin", "Not the leaver's", day).await;
    let risk = seed::risk(&pool, &workspace, LEAVER, "Supplier outage").await;
    let requests = [
        seed::evidence_request(
            &pool,
            &workspace,
            kept,
            LEAVER,
            "Quarterly access list",
            day,
        )
        .await,
        seed::evidence_request(&pool, &workspace, kept, LEAVER, "Restore test", day).await,
    ];
    let task = remediation(&pool, &workspace, "handover-check", LEAVER, day).await;
    let foreign = seed::control(&pool, &other, "foreign-op", "Foreign control", day).await;

    // Owned work: four groups with counts, the member's own items only.
    let (status, owned) = call(&app, OWNED, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{owned}");
    let control_ids: Vec<String> = controls.iter().map(i64::to_string).collect();
    assert_eq!(group(&owned, "control")["total"], 3);
    assert_eq!(ids(group(&owned, "control")), control_ids);
    assert_eq!(ids(group(&owned, "risk")), [risk.to_string()]);
    let request_group = group(&owned, "evidence_request");
    assert_eq!(request_group["total"], 2);
    assert_eq!(request_group["items"][0]["parentId"], kept.to_string());
    assert_eq!(ids(group(&owned, "remediation_task")), [task.to_string()]);
    for kind in ["control", "risk", "evidence_request", "remediation_task"] {
        assert_eq!(group(&owned, kind)["memberMayOwn"], true, "{kind}");
        assert_eq!(group(&owned, kind)["nextAfter"], Value::Null, "{kind}");
    }

    // As a participant the leaver could only answer evidence requests.
    let (status, as_participant) = call(
        &app,
        &format!("{OWNED}?role=participant"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (kind, may) in [
        ("control", false),
        ("risk", false),
        ("evidence_request", true),
        ("remediation_task", false),
    ] {
        assert_eq!(group(&as_participant, kind)["memberMayOwn"], may, "{kind}");
    }
    let (status, one_kind) = call(
        &app,
        &format!("{OWNED}?kind=control&after={}", controls[0]),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(group(&one_kind, "control")), control_ids[1..]);
    assert_eq!(one_kind["groups"].as_array().unwrap().len(), 1);
    for bad in [
        format!("{OWNED}?after=1"),
        format!("{OWNED}?kind=vendor"),
        format!("{OWNED}?role=reviewer&presets=administrator"),
    ] {
        let (status, body) = call(&app, &bad, Some(&admin), None).await;
        assert_eq!(
            (status, body),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }

    // Another workspace's member reads exactly like a member the workspace never had.
    let foreign_member = call(
        &app,
        "/api/members/foreign-op/owned-work",
        Some(&admin),
        None,
    )
    .await;
    let missing_member = call(
        &app,
        "/api/members/nobody-here/owned-work",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(foreign_member.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_member, missing_member);

    // Only members who manage members read or hand over owned work.
    let (status, body) = call(&app, OWNED, Some(&manager), None).await;
    assert_eq!(
        (status, body),
        (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
    );

    // Another workspace's control, or another workspace's new owner, answers like a missing one.
    let foreign_item = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-foreign",
            json!([{"kind": "control", "id": foreign.to_string(), "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    let missing_item = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-missing",
            json!([{"kind": "control", "id": "99999999", "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    assert_eq!(foreign_item.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_item, missing_item);
    let foreign_owner = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-foreign-owner",
            json!([{"kind": "control", "ownerMemberId": "foreign-op"}]),
        )),
    )
    .await;
    assert_eq!(foreign_owner, missing_item);
    let (status, body) = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-self",
            json!([{"kind": "control", "ownerMemberId": LEAVER}]),
        )),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM member_handovers WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );

    // Controls and the task go to the compliance manager, requests to the participant; the
    // participant may not own a control or a risk, so those two stay with the leaver.
    let assignments = json!([
        {"kind": "control", "ownerMemberId": "marcus-owner"},
        {"kind": "control", "id": controls[2].to_string(), "ownerMemberId": "sofia-participant"},
        {"kind": "risk", "ownerMemberId": "sofia-participant"},
        {"kind": "evidence_request", "ownerMemberId": "sofia-participant"},
        {"kind": "remediation_task", "id": task.to_string(), "ownerMemberId": "marcus-owner"},
    ]);
    let body = handover(&workspace, "handover-1", assignments.clone());
    let (status, first) = call(&app, HANDOVER, Some(&admin), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let handed: Vec<(String, String, String)> = first["handedOver"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
                item["ownerMemberId"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let to = |kind: &str, id: i64, owner: &str| (kind.to_owned(), id.to_string(), owner.to_owned());
    assert_eq!(
        handed,
        [
            to("control", controls[0], "marcus-owner"),
            to("control", controls[1], "marcus-owner"),
            to("evidence_request", requests[0], "sofia-participant"),
            to("evidence_request", requests[1], "sofia-participant"),
            to("remediation_task", task, "marcus-owner"),
        ]
    );
    assert_eq!(
        first["skipped"],
        json!([
            {"kind": "control", "id": controls[2].to_string(), "ownerMemberId": "sofia-participant", "reason": "owner_not_allowed"},
            {"kind": "risk", "id": risk.to_string(), "ownerMemberId": "sofia-participant", "reason": "owner_not_allowed"},
        ])
    );

    // Every item keeps its handover record beside its register's own owner change.
    let records: Vec<(String, i64, String, String, String, String)> = sqlx::query_as(
        "SELECT item_kind, item_id, from_member_id, to_member_id, handed_over_by_member_id, reason
         FROM member_handover_items WHERE workspace_id = $1 ORDER BY item_kind, item_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(records.len(), 5);
    assert!(records.iter().all(|(_, _, from, _, by, reason)| {
        from == LEAVER && by == "priya-admin" && reason == "Leaving the company"
    }));
    let owner: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT definition->>'ownerMemberId' FROM ({}) current WHERE current.id = $2",
        crate::control_register::current_control_definitions()
    )))
    .bind(&workspace)
    .bind(controls[0])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner, "marcus-owner");
    let reassigned: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT from_member_id, to_member_id, reason FROM control_evidence_request_reassignments
         WHERE workspace_id = $1 ORDER BY evidence_request_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        reassigned,
        vec![
            (
                LEAVER.to_owned(),
                "sofia-participant".to_owned(),
                "Leaving the company".to_owned()
            );
            2
        ]
    );
    let task_owner: String = sqlx::query_scalar(
        "SELECT owner_member_id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(task_owner, "marcus-owner");
    let control_events =
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'control_revised'";
    let revisions = "SELECT count(*) FROM program_control_revisions WHERE workspace_id = $1";
    assert_eq!(count(&pool, control_events, &workspace).await, 2);
    assert_eq!(count(&pool, revisions, &workspace).await, 2);

    // An exact retry answers the same and records nothing twice; the same request ID for another
    // handover is refused.
    let (status, again) = call(&app, HANDOVER, Some(&admin), Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["handedOver"], first["handedOver"]);
    assert_eq!(again["skipped"], first["skipped"]);
    let items = "SELECT count(*) FROM member_handover_items WHERE workspace_id = $1";
    assert_eq!(count(&pool, items, &workspace).await, 5);
    assert_eq!(count(&pool, revisions, &workspace).await, 2);
    let mut changed = handover(&workspace, "handover-1", assignments);
    changed["reason"] = json!("Moving teams");
    let (status, body) = call(&app, HANDOVER, Some(&admin), Some(changed)).await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // What was not handed over stays the leaver's, and still shows once the leaver is deactivated.
    let (status, _) = call(
        &app,
        "/api/members/lena-leaver/deactivate",
        Some(&admin),
        Some(json!({"workspaceId": workspace, "memberId": "priya-admin", "requestId": "deactivate-1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, left) = call(&app, OWNED, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(group(&left, "control")), [controls[2].to_string()]);
    assert_eq!(ids(group(&left, "risk")), [risk.to_string()]);
    assert_eq!(group(&left, "evidence_request")["total"], 0);
    assert_eq!(group(&left, "remediation_task")["total"], 0);
    assert_eq!(group(&left, "control")["memberMayOwn"], false);

    // A deactivated member's leftover work can still be handed over.
    let (status, later) = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-2",
            json!([
                {"kind": "control", "ownerMemberId": "marcus-owner"},
                {"kind": "risk", "ownerMemberId": "marcus-owner"},
            ]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{later}");
    assert_eq!(later["handedOver"].as_array().unwrap().len(), 2);
    assert_eq!(later["skipped"], json!([]));
    let risk_events =
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'risk_revised'";
    assert_eq!(count(&pool, risk_events, &workspace).await, 1);
    assert_eq!(count(&pool, items, &workspace).await, 7);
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

fn item(body: &Value, kind: &str, id: &str) -> Value {
    body.as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == kind && item["id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("no {kind} {id} in {body}"))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn corrective_actions_and_policies_are_handed_over_and_each_items_history_names_the_handover()
{
    let pool = pool().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let day = today(&pool).await.checked_add_days(Days::new(5)).unwrap();

    let admin = sign_in(&pool, &app, &workspace, "priya-admin", Role::Operator).await;
    let leaver = sign_in(&pool, &app, &workspace, LEAVER, Role::Operator).await;
    sign_in(&pool, &app, &workspace, "marcus-owner", Role::Operator).await;
    sign_in(
        &pool,
        &app,
        &workspace,
        "sofia-participant",
        Role::Participant,
    )
    .await;
    let foreign = sign_in(&pool, &app, &other, "foreign-op", Role::Operator).await;

    let policy_body = |workspace: &str, member: &str, request: &str| {
        json!({
            "workspaceId": workspace, "memberId": member, "requestId": request,
            "title": "Access Control Policy", "content": "Grant access by role.",
        })
    };
    let (status, created) = call(
        &app,
        "/api/program/policies",
        Some(&leaver),
        Some(policy_body(&workspace, LEAVER, "policy-1")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let policy = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let (status, created) = call(
        &app,
        "/api/program/policies",
        Some(&foreign),
        Some(policy_body(&other, "foreign-op", "policy-foreign")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let foreign_policy = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let (status, created) = call(
        &app,
        "/api/nonconformities",
        Some(&admin),
        Some(json!({
            "workspaceId": workspace, "memberId": "priya-admin", "requestId": "nc-1",
            "sourceKind": "incident", "title": "Backups not tested",
            "description": "Synthetic nonconformity for the handover test.", "severity": "high",
            "ownerMemberId": LEAVER, "discoveredOn": day, "dueOn": day,
            "dueReason": "Initial test due date.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let nc = created["nonconformity"]["id"].as_str().unwrap().to_owned();
    let control = seed::control(&pool, &workspace, LEAVER, "Access reviews", day).await;
    let risk = seed::risk(&pool, &workspace, LEAVER, "Supplier outage").await;
    let task = remediation(&pool, &workspace, "handover-history", LEAVER, day).await;

    // The corrective action and the policy are listed as the leaver's work.
    let (status, owned) = call(&app, OWNED, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{owned}");
    assert_eq!(
        ids(group(&owned, "corrective_action")),
        std::slice::from_ref(&nc)
    );
    assert_eq!(ids(group(&owned, "policy")), std::slice::from_ref(&policy));
    assert_eq!(
        group(&owned, "policy")["items"][0]["title"],
        "Access Control Policy"
    );
    assert_eq!(group(&owned, "corrective_action")["memberMayOwn"], true);
    let (status, as_participant) = call(
        &app,
        &format!("{OWNED}?role=participant"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(group(&as_participant, "policy")["memberMayOwn"], false);
    let (status, owners) = call(
        &app,
        "/api/members/lena-leaver/handover-owners?kind=policy",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owners}");
    assert!(!member_ids(&owners).contains(&"sofia-participant"));
    assert!(member_ids(&owners).contains(&"marcus-owner"));

    // Another workspace's policy reads exactly like a policy the workspace never had.
    let foreign_item = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "foreign-policy",
            json!([{"kind": "policy", "id": foreign_policy, "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    let missing_item = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "missing-policy",
            json!([{"kind": "policy", "id": "999999999", "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    assert_eq!(foreign_item.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_item, missing_item);

    // Another workspace's corrective action reads exactly like one the workspace never had.
    let (status, created) = call(
        &app,
        "/api/nonconformities",
        Some(&foreign),
        Some(json!({
            "workspaceId": other, "memberId": "foreign-op", "requestId": "nc-foreign",
            "sourceKind": "incident", "title": "Foreign backups not tested",
            "description": "Synthetic nonconformity of another workspace.", "severity": "high",
            "ownerMemberId": "foreign-op", "discoveredOn": day, "dueOn": day,
            "dueReason": "Initial test due date.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let foreign_nc = created["nonconformity"]["id"].as_str().unwrap().to_owned();
    let foreign_item = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "foreign-corrective-action",
            json!([{"kind": "corrective_action", "id": foreign_nc, "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    let missing_item = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "missing-corrective-action",
            json!([{"kind": "corrective_action", "id": "999999999", "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    assert_eq!(foreign_item.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_item, missing_item);

    // Groups go to Marcus; the policy, chosen on its own for a participant, stays with the leaver.
    let (status, moved) = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-1",
            json!([
                {"kind": "control", "ownerMemberId": "marcus-owner"},
                {"kind": "risk", "ownerMemberId": "marcus-owner"},
                {"kind": "remediation_task", "ownerMemberId": "marcus-owner"},
                {"kind": "corrective_action", "ownerMemberId": "marcus-owner"},
                {"kind": "policy", "ownerMemberId": "marcus-owner"},
                {"kind": "policy", "id": policy, "ownerMemberId": "sofia-participant"},
            ]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    for (kind, id) in [
        ("control", control.to_string()),
        ("risk", risk.to_string()),
        ("remediation_task", task.to_string()),
        ("corrective_action", nc.clone()),
    ] {
        assert_eq!(
            item(&moved["handedOver"], kind, &id)["ownerMemberId"],
            "marcus-owner"
        );
    }
    assert_eq!(
        moved["skipped"],
        json!([{"kind": "policy", "id": policy, "ownerMemberId": "sofia-participant",
                "reason": "owner_not_allowed"}])
    );

    // Each moved item's own history names the handover beside its owner change.
    let (status, revisions) = call(
        &app,
        &format!("/api/controls/{control}/revisions"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revisions}");
    assert_eq!(
        revisions["revisions"][0]["revisedByMemberId"],
        "priya-admin"
    );
    assert_eq!(
        revisions["revisions"][0]["handover"],
        json!({"reason": "Leaving the company"})
    );
    assert!(revisions["revisions"][1].get("handover").is_none());
    let (status, revisions) = call(
        &app,
        &format!("/api/program/risks/{risk}/revisions"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revisions}");
    assert_eq!(
        revisions["handovers"],
        json!([{"revision": revisions["revisions"][0]["revision"], "reason": "Leaving the company"}])
    );
    let (status, read) = call(
        &app,
        &format!("/api/remediations/{task}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let handed = read["history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry.get("handover").is_some())
        .unwrap_or_else(|| panic!("no handover in {read}"));
    assert_eq!(handed["owner"]["id"], "marcus-owner");
    assert_eq!(handed["handover"]["reason"], "Leaving the company");
    assert_eq!(handed["handover"]["from"]["id"], LEAVER);
    let (status, revisions) = call(
        &app,
        &format!("/api/nonconformities/{nc}/revisions"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revisions}");
    assert_eq!(revisions["revisions"][0]["ownerMemberId"], "marcus-owner");
    assert_eq!(
        revisions["revisions"][0]["handover"],
        json!({"reason": "Leaving the company"})
    );
    let linked: i64 = count(
        &pool,
        "SELECT count(*) FROM member_handover_items handover
         JOIN remediation_task_history history
           ON (history.workspace_id, history.id) = (handover.workspace_id, handover.remediation_history_id)
         WHERE handover.workspace_id = $1 AND history.kind = 'assigned'
           AND history.owner_member_id = 'marcus-owner'
           AND handover.item_kind IN ('remediation_task', 'corrective_action')",
        &workspace,
    )
    .await;
    let corrective_task: Option<i64> = sqlx::query_scalar(
        "SELECT remediation_task_id FROM nonconformities WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(nc.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked, 1 + i64::from(corrective_task.is_some()));

    // The policy goes to an operator in a second handover, with its owner change's records.
    let (status, moved) = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-2",
            json!([{"kind": "policy", "id": policy, "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["skipped"], json!([]));
    let (status, revisions) = call(
        &app,
        &format!("/api/program/policies/{policy}/governance/revisions"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revisions}");
    assert_eq!(revisions["revisions"][0]["owner"]["id"], "marcus-owner");
    assert_eq!(revisions["revisions"][0]["previousOwner"]["id"], LEAVER);
    assert_eq!(
        revisions["revisions"][0]["handover"],
        json!({"reason": "Leaving the company"})
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'policy_owner_changed'",
            &workspace,
        )
        .await,
        1
    );
    let (status, owned) = call(&app, OWNED, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    for group in owned["groups"].as_array().unwrap() {
        assert_eq!(group["total"], 0, "{group}");
    }
}

/// A workspace where Priya administers members, Lena owns one control and Marcus may take it.
async fn departure(pool: &PgPool, app: &Router) -> (String, String, i64) {
    let workspace = access::random_token().unwrap();
    let day = today(pool).await.checked_add_days(Days::new(5)).unwrap();
    let admin = sign_in(pool, app, &workspace, "priya-admin", Role::Operator).await;
    sign_in(pool, app, &workspace, LEAVER, Role::Operator).await;
    sign_in(pool, app, &workspace, "marcus-owner", Role::Operator).await;
    let control = seed::control(pool, &workspace, LEAVER, "Access reviews", day).await;
    (workspace, admin, control)
}

/// Lena's controls go to Marcus and she is deactivated in the same request.
fn deactivating(workspace: &str, request: &str) -> Value {
    let mut body = handover(
        workspace,
        request,
        json!([{"kind": "control", "ownerMemberId": "marcus-owner"}]),
    );
    body["memberChange"] = json!({"action": "deactivate"});
    body
}

fn spawn_handover(app: &Router, admin: &str, body: Value) -> JoinHandle<(StatusCode, Value)> {
    let app = app.clone();
    let admin = admin.to_owned();
    tokio::spawn(async move { call(&app, HANDOVER, Some(&admin), Some(body)).await })
}

async fn backend(connection: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .unwrap()
}

async fn lock(connection: &mut PgConnection, sql: &str, workspace: &str, id: &str) {
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .bind(id)
        .execute(connection)
        .await
        .expect("a deadlock aborted the concurrent writer");
}

const LOCK_CONTROL: &str = "SELECT 1 FROM program_controls
                            WHERE workspace_id = $1 AND id = $2::bigint FOR UPDATE";
const SHARE_MEMBER: &str = "SELECT 1 FROM workspace_members
                            WHERE workspace_id = $1 AND member_id = $2 FOR SHARE";

/// `true` once a statement waits on a lock backend `holder` holds, `false` when `task` ends first.
async fn waits_on(pool: &PgPool, holder: i32, task: &JoinHandle<(StatusCode, Value)>) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                WHERE wait_event_type = 'Lock'
                                  AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting {
                return true;
            }
            if task.is_finished() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the handover neither waited nor ended")
}

async fn answer(task: JoinHandle<(StatusCode, Value)>) -> (StatusCode, Value) {
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the handover did not end")
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_handover_that_deactivates_waits_for_an_edit_of_the_leavers_control_and_both_end() {
    let pool = pool().await;
    let app = app(&pool);
    let (workspace, admin, control) = departure(&pool, &app).await;

    // An edit holds the control, as a control revision does before it checks the owner.
    let mut edit = pool.begin().await.unwrap();
    let editor = backend(&mut edit).await;
    lock(&mut edit, LOCK_CONTROL, &workspace, &control.to_string()).await;
    let task = spawn_handover(
        &app,
        &admin,
        deactivating(&workspace, "handover-during-edit"),
    );
    assert!(
        waits_on(&pool, editor, &task).await,
        "the handover did not wait for the edit"
    );

    // The edit then holds the owner's row, as the revision's owner check does, and commits.
    lock(&mut edit, SHARE_MEMBER, &workspace, LEAVER).await;
    edit.commit().await.unwrap();

    let (status, done) = answer(task).await;
    assert_eq!(status, StatusCode::CREATED, "{done}");
    assert_eq!(
        done["handedOver"],
        json!([{"kind": "control", "id": control.to_string(), "ownerMemberId": "marcus-owner"}])
    );
    assert!(done["member"]["deactivatedAt"].is_string(), "{done}");
    assert_eq!(
        control_owner(&pool, &workspace, control).await,
        "marcus-owner"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_leavers_own_write_during_a_handover_that_deactivates_them_ends_and_the_handover_is_sent_again()
 {
    let pool = pool().await;
    let app = app(&pool);
    let (workspace, admin, control) = departure(&pool, &app).await;

    // Lena's own request holds her row from its guard on, then locks the control it changes.
    let mut write = pool.begin().await.unwrap();
    let writer = backend(&mut write).await;
    lock(&mut write, SHARE_MEMBER, &workspace, LEAVER).await;
    let body = deactivating(&workspace, "handover-during-own-write");
    let task = spawn_handover(&app, &admin, body.clone());
    waits_on(&pool, writer, &task).await;
    lock(&mut write, LOCK_CONTROL, &workspace, &control.to_string()).await;
    write.commit().await.unwrap();

    // The handover gives way without moving anything, and the same request then goes through.
    let refused = answer(task).await;
    assert_eq!(
        refused,
        (StatusCode::CONFLICT, json!({"error": "member_busy"}))
    );
    assert_eq!(control_owner(&pool, &workspace, control).await, LEAVER);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM member_handovers WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );
    let (status, done) = call(&app, HANDOVER, Some(&admin), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{done}");
    assert!(done["member"]["deactivatedAt"].is_string(), "{done}");
    assert_eq!(
        control_owner(&pool, &workspace, control).await,
        "marcus-owner"
    );
}

/// Asks `assignee` for the quarterly evidence of control `control`.
async fn schedule(pool: &PgPool, workspace: &str, control: i64, assignee: &str) {
    sqlx::query(
        "UPDATE program_controls
         SET evidence_cadence = 'periodic_manual', evidence_interval = 'quarterly',
             evidence_assignee_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(control)
    .bind(assignee)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_handed_over_control_asks_its_new_owner_for_evidence_when_the_leaver_was_asked() {
    let pool = pool().await;
    let app = app(&pool);
    let (workspace, admin, asked_leaver) = departure(&pool, &app).await;
    sign_in(&pool, &app, &workspace, "omar-operator", Role::Operator).await;
    let day = today(&pool).await.checked_add_days(Days::new(5)).unwrap();
    let asked_omar = seed::control(&pool, &workspace, LEAVER, "Backup tests", day).await;
    schedule(&pool, &workspace, asked_leaver, LEAVER).await;
    schedule(&pool, &workspace, asked_omar, "omar-operator").await;

    let (status, moved) = call(
        &app,
        HANDOVER,
        Some(&admin),
        Some(handover(
            &workspace,
            "handover-assignee",
            json!([{"kind": "control", "ownerMemberId": "marcus-owner"}]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["skipped"], json!([]));

    // One revision changes the owner, and the evidence assignee only where it was the leaver,
    // with the activity a control revision records.
    for (control, before, after, fields) in [
        (
            asked_leaver,
            LEAVER,
            "marcus-owner",
            vec!["owner", "evidence_assignee"],
        ),
        (asked_omar, "omar-operator", "omar-operator", vec!["owner"]),
    ] {
        let (status, history) = call(
            &app,
            &format!("/api/controls/{control}/revisions"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{history}");
        let latest = &history["revisions"][0];
        assert_eq!(latest["revision"], 2, "{history}");
        assert_eq!(latest["ownerMemberId"], "marcus-owner");
        assert_eq!(latest["evidenceAssigneeMemberId"], after);
        assert_eq!(history["revisions"][1]["evidenceAssigneeMemberId"], before);
        let changed: Vec<&str> = latest["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|change| change["field"].as_str().unwrap())
            .collect();
        assert_eq!(changed, fields, "{history}");
        assert_eq!(latest["handover"], json!({"reason": "Leaving the company"}));
        let revised: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'control_revised' AND control_id = $2",
        )
        .bind(&workspace)
        .bind(control)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(revised, 1);
    }
}
