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
    sqlx::query_scalar(sql)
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
        format!("{OWNED}?kind=policy"),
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
    let owner: String = sqlx::query_scalar(&format!(
        "SELECT definition->>'ownerMemberId' FROM ({}) current WHERE current.id = $2",
        crate::control_register::current_control_definitions()
    ))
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
