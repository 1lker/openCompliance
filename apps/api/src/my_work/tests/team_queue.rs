use std::collections::BTreeSet;

use axum::{
    body::{Body, to_bytes},
    http::{Request, header},
};
use tower::ServiceExt;

use super::*;
use crate::{
    control_register::starter_controls::library, framework_packs::catalogue,
    github_tests::rules::ORGANIZATION_RULES,
};

const BULK_ASSIGN: &str = "/api/my-work/bulk/assign-owner";
const BULK_DUE_DATE: &str = "/api/my-work/bulk/due-date";
const OVERDUE_EVIDENCE: &str = "/api/workspace/readiness/evidence-requests";
const NEEDS_ATTENTION: &str = "/api/workspace/readiness/needs-attention";
const ACTIVITY: &str = "/api/workspace/activity";

const CTRL_REVS_SQL: &str = "SELECT COUNT(*) FROM program_control_revisions
     WHERE workspace_id = $1 AND control_id = $2";
const ER_REASSIGNS_SQL: &str = "SELECT COUNT(*) FROM control_evidence_request_reassignments
     WHERE workspace_id = $1 AND evidence_request_id = $2";
const ER_DUE_CHANGES_SQL: &str = "SELECT COUNT(*) FROM control_evidence_request_due_changes
     WHERE workspace_id = $1 AND evidence_request_id = $2";
const REM_HIST_SQL: &str = "SELECT COUNT(*) FROM remediation_task_history
     WHERE workspace_id = $1 AND task_id = $2";
const NC_REVS_SQL: &str = "SELECT COUNT(*) FROM nonconformity_revisions
     WHERE workspace_id = $1 AND nonconformity_id = $2";
const VENDOR_REVS_SQL: &str = "SELECT COUNT(*) FROM vendor_revisions
     WHERE workspace_id = $1 AND vendor_id = $2";

type ActivityRow = (String, String, Option<i64>, Option<i32>, Option<String>);

async fn put_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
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

async fn max_activity_event_id(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM access_events WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn activity_events_after(pool: &PgPool, workspace: &str, after_id: i64) -> Vec<ActivityRow> {
    sqlx::query_as(
        "SELECT kind, member_id, control_id, control_revision, audit_item_id
         FROM access_events
         WHERE workspace_id = $1 AND id > $2
         ORDER BY id ASC",
    )
    .bind(workspace)
    .bind(after_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn api_activity_after(app: &Router, cookie: &str, after_id: i64) -> Vec<Value> {
    let (status, body) = call(app, ACTIVITY, Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["id"].as_str().unwrap().parse::<i64>().unwrap() > after_id)
        .rev()
        .cloned()
        .collect()
}

async fn count_where(pool: &PgPool, sql: &str, workspace: &str, id: i64) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn control_rev_definition(
    pool: &PgPool,
    workspace: &str,
    control_id: i64,
    rev: i32,
) -> Value {
    let def: sqlx::types::Json<Value> = sqlx::query_scalar(
        "SELECT definition
         FROM program_control_revisions
         WHERE workspace_id = $1 AND control_id = $2 AND revision = $3",
    )
    .bind(workspace)
    .bind(control_id)
    .bind(rev)
    .fetch_one(pool)
    .await
    .unwrap();
    def.0
}

async fn insert_legacy_rev2(
    pool: &PgPool,
    workspace: &str,
    control_id: i64,
    title: &str,
    next_review_on: NaiveDate,
    request_id: &str,
) {
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, $3, 'priya-shah', $4)",
    )
    .bind(workspace)
    .bind(control_id)
    .bind(sqlx::types::Json(json!({
        "title": title,
        "objective": "Synthetic objective",
        "scope": "Synthetic scope",
        "ownerMemberId": "priya-shah",
        "applicability": "applicable",
        "applicabilityRationale": null,
        "nextReviewOn": next_review_on.to_string(),
    })))
    .bind(request_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn sign_in_with_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    cookie
}

fn items_in(body: &Value, group: &str) -> Vec<Value> {
    body["groups"][group]["items"].as_array().unwrap().to_vec()
}

fn all_items(body: &Value) -> Vec<(String, Value)> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| {
        items_in(body, group)
            .into_iter()
            .map(move |item| (group.to_owned(), item))
    })
    .collect()
}

async fn seed_remediation(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    target: &str,
    owner: &str,
    due_on: NaiveDate,
) -> i64 {
    seed::connector_run(pool, workspace, check_id, target, "2026-11-28T09:00:00Z").await;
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

async fn seed_vendor_review(
    pool: &PgPool,
    workspace: &str,
    name: &str,
    owner: &str,
    next_review_on: NaiveDate,
) -> i64 {
    let vendor_id: i64 = sqlx::query_scalar(
        "INSERT INTO vendors (workspace_id,created_by_member_id,request_id)
         VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(workspace)
    .bind(owner)
    .bind(format!("vendor-{name}"))
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vendor_revisions (
             workspace_id,vendor_id,revision,change,name,service,owner_member_id,
             data_shared,processing_role,country,status,next_review_on,
             approved_by_member_id,approved_on,revised_by_member_id,request_id,request_digest
         )
         VALUES (
             $1,$2,1,'created',$3,'Synthetic service',$4,
             'none','none','US','approved',$5,
             $4,$5,$4,$6,decode(repeat('a',64),'hex')
         )",
    )
    .bind(workspace)
    .bind(vendor_id)
    .bind(name)
    .bind(owner)
    .bind(next_review_on)
    .bind(format!("vendor-rev-{name}"))
    .execute(pool)
    .await
    .unwrap();
    vendor_id
}

#[allow(clippy::too_many_arguments)]
async fn create_nonconformity(
    app: &Router,
    cookie: &str,
    workspace: &str,
    actor: &str,
    owner: &str,
    request_id: &str,
    title: &str,
    due_on: NaiveDate,
) -> String {
    let (status, body) = call(
        app,
        "/api/nonconformities",
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": actor,
            "requestId": request_id,
            "sourceKind": "incident",
            "title": title,
            "description": "Synthetic nonconformity for team work queue test.",
            "severity": "high",
            "ownerMemberId": owner,
            "discoveredOn": due_on,
            "dueOn": due_on,
            "dueReason": "Initial test due date.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["nonconformity"]["id"].as_str().unwrap().to_owned()
}

async fn delete_member(pool: &PgPool, workspace: &str, member_id: &str) {
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = $2")
        .bind(workspace)
        .bind(member_id)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn team_scopes_no_owner_overview_parity_filters_and_role_access() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    // Seed a second workspace with active and departed items to prove zero cross-workspace leakage.
    let _foreign_op = sign_in(
        &pool,
        &app,
        &foreign_workspace,
        "foreign-op",
        Role::Operator,
    )
    .await;
    let _foreign_departed = sign_in(
        &pool,
        &app,
        &foreign_workspace,
        "foreign-departed",
        Role::Operator,
    )
    .await;
    let foreign_ctrl_active = seed::control(
        &pool,
        &foreign_workspace,
        "foreign-op",
        "Foreign active control",
        behind(today, 3),
    )
    .await;
    let _foreign_ctrl_departed = seed::control(
        &pool,
        &foreign_workspace,
        "foreign-departed",
        "Foreign departed control",
        behind(today, 2),
    )
    .await;
    let _foreign_er_departed = seed::evidence_request(
        &pool,
        &foreign_workspace,
        foreign_ctrl_active,
        "foreign-departed",
        "Foreign departed ER",
        behind(today, 1),
    )
    .await;
    let _foreign_risk_departed = seed::risk(
        &pool,
        &foreign_workspace,
        "foreign-departed",
        "Foreign departed risk",
    )
    .await;
    delete_member(&pool, &foreign_workspace, "foreign-departed").await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let cm = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "claire-mgr",
        &[Preset::ComplianceManager],
    )
    .await;
    let marcus = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "marcus-owner",
        &[Preset::ControlOwner],
    )
    .await;
    let contrib = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "dan-contrib",
        &[Preset::Contributor],
    )
    .await;
    let admin_only = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "alex-admin",
        &[Preset::Administrator],
    )
    .await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let tomas = sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;
    let _departed = sign_in(&pool, &app, &workspace, "departed-op", Role::Operator).await;

    // Two overdue controls for marcus (grouped in mine, individual rows in everyone).
    let marcus_ctrl_a = seed::control(
        &pool,
        &workspace,
        "marcus-owner",
        "Marcus control A",
        behind(today, 4),
    )
    .await;
    let marcus_ctrl_b = seed::control(
        &pool,
        &workspace,
        "marcus-owner",
        "Marcus control B",
        behind(today, 2),
    )
    .await;
    let priya_ctrl = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Priya due-soon control",
        ahead(today, 3),
    )
    .await;

    // Evidence requests: overdue across priya, sofia, departed + due soon + upcoming.
    let er_priya_overdue = seed::evidence_request(
        &pool,
        &workspace,
        priya_ctrl,
        "priya-shah",
        "Priya overdue ER",
        behind(today, 5),
    )
    .await;
    let er_sofia_overdue = seed::evidence_request(
        &pool,
        &workspace,
        priya_ctrl,
        "sofia-rossi",
        "Sofia overdue ER",
        behind(today, 3),
    )
    .await;
    let er_departed_overdue = seed::evidence_request(
        &pool,
        &workspace,
        marcus_ctrl_a,
        "departed-op",
        "Departed overdue ER",
        behind(today, 1),
    )
    .await;
    let er_sofia_due_soon = seed::evidence_request(
        &pool,
        &workspace,
        marcus_ctrl_b,
        "sofia-rossi",
        "Sofia due soon ER",
        ahead(today, 5),
    )
    .await;
    let er_priya_upcoming = seed::evidence_request(
        &pool,
        &workspace,
        priya_ctrl,
        "priya-shah",
        "Priya upcoming ER",
        ahead(today, 14),
    )
    .await;

    // Open remediation task for contributor, orphaned remediation task, and fixed task awaiting verification.
    let rem_active = seed_remediation(
        &pool,
        &workspace,
        "rem-check-active",
        "rem-target-active",
        "dan-contrib",
        ahead(today, 2),
    )
    .await;
    let rem_departed = seed_remediation(
        &pool,
        &workspace,
        "rem-check-departed",
        "rem-target-departed",
        "departed-op",
        behind(today, 2),
    )
    .await;
    let fix_doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Fix proof', 'internal', 'priya-shah', 'priya-shah', 'fix-doc-1')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 12, 'application/pdf', 'fix.pdf', 'dan-contrib', 'fix-doc-1')",
    )
    .bind(&workspace)
    .bind(fix_doc_id)
    .bind("c".repeat(64))
    .execute(&pool)
    .await
    .unwrap();
    let rem_verify: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
              severity, default_due_on, due_on, fix_document_id, fix_document_version,
              fixed_by, fixed_at)
         VALUES ($1, 'review_disposition', 'rem-check-verify', 'dan-contrib', 'priya-shah',
                 'priya-shah', 'high', $2, $2, $3, 1, 'dan-contrib', statement_timestamp())
         RETURNING id",
    )
    .bind(&workspace)
    .bind(ahead(today, 10))
    .bind(fix_doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Orphaned controls (upcoming, overdue, undated), risk, corrective action, and vendor.
    let departed_ctrl = seed::control(
        &pool,
        &workspace,
        "departed-op",
        "Departed control",
        ahead(today, 10),
    )
    .await;
    let departed_overdue_ctrl = seed::control(
        &pool,
        &workspace,
        "departed-op",
        "Departed overdue control",
        behind(today, 2),
    )
    .await;
    let departed_undated_ctrl = seed::control(
        &pool,
        &workspace,
        "departed-op",
        "Departed undated control",
        ahead(today, 10),
    )
    .await;
    sqlx::query(
        "INSERT INTO program_control_reviews
             (workspace_id, control_id, revision, outcome, note, sets_next_review, next_review_on,
              reviewed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'confirmed_unchanged', 'Cleared next review date', true, NULL,
                 'priya-shah', 'clear-next-review-1')",
    )
    .bind(&workspace)
    .bind(departed_undated_ctrl)
    .execute(&pool)
    .await
    .unwrap();
    let departed_risk = seed::risk(&pool, &workspace, "departed-op", "Departed risk").await;
    let departed_nc = create_nonconformity(
        &app,
        &priya,
        &workspace,
        "priya-shah",
        "departed-op",
        "nc-departed-1",
        "Departed corrective action",
        behind(today, 2),
    )
    .await;
    let departed_vendor = seed_vendor_review(
        &pool,
        &workspace,
        "Departed Vendor",
        "departed-op",
        behind(today, 6),
    )
    .await;

    // External work: engagement (stays mine-only), finding (in everyone), policy ack (in everyone).
    let _eng = seed::engagement(&pool, &workspace, "ines-ortega", "SOC 2 Type II").await;
    let _finding = seed::finding(&pool, &workspace, "tomas-novak", "Pentest finding").await;
    let ack = seed::acknowledgement(&pool, &workspace, "sofia-rossi", "InfoSec Policy").await;
    let ack_policy_id: i64 = sqlx::query_scalar(
        "SELECT policy_id
         FROM policy_acknowledgement_assignments
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(ack)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Revoke departed-op so their items become unowned.
    delete_member(&pool, &workspace, "departed-op").await;

    // Acceptance #1 + 387-3: `no_owner` lists every open item without an eligible active owner
    // once, placing scheduled unowned controls in their true urgency buckets as `control_review`
    // and only undated unowned controls in `noDate` as `control_owner`.
    let (status, no_owner) = call(
        &app,
        &format!("{MY_WORK}?scope=no_owner"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_owner}");
    assert_eq!(no_owner["scope"], "no_owner");
    assert_eq!(no_owner["dueSoonDays"], 7);
    let no_owner_items = all_items(&no_owner);
    assert_eq!(no_owner_items.len(), 8, "{no_owner_items:?}");
    let no_owner_pairs: BTreeSet<(String, String)> = no_owner_items
        .iter()
        .map(|(_, item)| {
            assert_eq!(
                item["ownerActive"], false,
                "expected ownerActive=false: {item}"
            );
            assert_eq!(
                item["canAssignOwner"], true,
                "expected canAssignOwner=true: {item}"
            );
            if item["kind"] == "remediation_task" {
                // `remediation_tasks.owner_member_id` is cleared by FK `ON DELETE SET NULL`.
                assert!(item.get("owner").is_none(), "{item}");
            } else {
                assert_eq!(item["owner"]["id"], "departed-op", "{item}");
                assert_eq!(item["owner"]["active"], false, "{item}");
            }
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected_no_owner: BTreeSet<(String, String)> = [
        ("control_review", departed_ctrl.to_string()),
        ("control_review", departed_overdue_ctrl.to_string()),
        ("control_owner", departed_undated_ctrl.to_string()),
        ("risk_owner", departed_risk.to_string()),
        ("evidence_request", er_departed_overdue.to_string()),
        ("remediation_task", rem_departed.to_string()),
        ("corrective_action", departed_nc.clone()),
        ("vendor_review", departed_vendor.to_string()),
    ]
    .into_iter()
    .map(|(k, id)| (k.to_owned(), id))
    .collect();
    assert_eq!(no_owner_pairs, expected_no_owner);

    let departed_ctrl_id = departed_ctrl.to_string();
    let departed_overdue_id = departed_overdue_ctrl.to_string();
    let departed_undated_id = departed_undated_ctrl.to_string();

    let upcoming_departed = items_in(&no_owner, "upcoming")
        .into_iter()
        .find(|i| {
            i["kind"] == "control_review" && i["id"].as_str() == Some(departed_ctrl_id.as_str())
        })
        .expect("departed_ctrl present as control_review in upcoming");
    assert_eq!(upcoming_departed["ownerActive"], false);
    assert_eq!(upcoming_departed["canAssignOwner"], true);
    assert_eq!(upcoming_departed["dueOn"], json!(ahead(today, 10)));

    let overdue_departed = items_in(&no_owner, "overdue")
        .into_iter()
        .find(|i| {
            i["kind"] == "control_review" && i["id"].as_str() == Some(departed_overdue_id.as_str())
        })
        .expect("departed_overdue_ctrl present as control_review in overdue");
    assert_eq!(overdue_departed["ownerActive"], false);
    assert_eq!(overdue_departed["canAssignOwner"], true);
    assert_eq!(overdue_departed["dueOn"], json!(behind(today, 2)));
    assert!(
        !items_in(&no_owner, "noDate")
            .iter()
            .any(|i| i["id"].as_str() == Some(departed_overdue_id.as_str())),
        "scheduled overdue control must not duplicate in noDate"
    );

    let undated_departed = items_in(&no_owner, "noDate")
        .into_iter()
        .find(|i| {
            i["kind"] == "control_owner" && i["id"].as_str() == Some(departed_undated_id.as_str())
        })
        .expect("departed_undated_ctrl present once as control_owner in noDate");
    assert_eq!(undated_departed["ownerActive"], false);
    assert_eq!(undated_departed["canAssignOwner"], true);
    assert!(undated_departed["dueOn"].is_null());

    let no_owner_total: i64 = [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .map(|g| no_owner["groups"][g]["total"].as_i64().unwrap())
    .sum();
    assert_eq!(no_owner_total, 8);

    // 387-3: Overview `overdueReviews` matches `scope=everyone&kind=control_review`
    // `groups.overdue` in both total and exact ID set (including unowned overdue controls).
    let (status, attention) = call(&app, NEEDS_ATTENTION, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let overview_overdue_ctrl_ids: BTreeSet<String> = attention["groups"]["overdueReviews"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect();
    let (status, everyone_cr) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone&kind=control_review"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{everyone_cr}");
    assert_eq!(
        everyone_cr["groups"]["overdue"]["total"],
        attention["groups"]["overdueReviews"]["total"]
    );
    let queue_overdue_ctrl_ids: BTreeSet<String> = items_in(&everyone_cr, "overdue")
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(queue_overdue_ctrl_ids, overview_overdue_ctrl_ids);
    assert_eq!(
        queue_overdue_ctrl_ids,
        BTreeSet::from([
            marcus_ctrl_a.to_string(),
            marcus_ctrl_b.to_string(),
            departed_overdue_ctrl.to_string(),
        ])
    );

    // Acceptance #2: `scope=everyone&kind=evidence_request` overdue matches Overview's "All overdue".
    let (status, overview) = call(
        &app,
        &format!("{OVERDUE_EVIDENCE}?scope=all"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let overview_ids: BTreeSet<String> = overview["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect();
    let (status, everyone_er) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone&kind=evidence_request"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{everyone_er}");
    assert_eq!(everyone_er["scope"], "everyone");
    assert_eq!(
        everyone_er["groups"]["overdue"]["total"],
        overview["totalOverdue"]
    );
    let queue_overdue_er_ids: BTreeSet<String> = items_in(&everyone_er, "overdue")
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(queue_overdue_er_ids, overview_ids);
    assert_eq!(
        queue_overdue_er_ids,
        BTreeSet::from([
            er_priya_overdue.to_string(),
            er_sofia_overdue.to_string(),
            er_departed_overdue.to_string(),
        ])
    );
    // Due-soon and upcoming buckets also split cleanly using dueSoonDays=7.
    assert_eq!(
        items_in(&everyone_er, "dueSoon")
            .iter()
            .map(|i| i["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        vec![er_sofia_due_soon.to_string()]
    );
    assert_eq!(
        items_in(&everyone_er, "upcoming")
            .iter()
            .map(|i| i["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        vec![er_priya_upcoming.to_string()]
    );
    // `asked` stays unfiltered by `kind` so the filter picker keeps all scope kinds.
    assert!(
        everyone_er["asked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "control_review")
    );

    // `scope=everyone` shows individual control_review rows (un-grouped, count=1), hides `engagement`,
    // includes `finding` and `policy_acknowledgement`, and marks `verify_fix` non-assignable.
    let (status, everyone) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{everyone}");
    let all_ev = all_items(&everyone);
    assert!(!all_ev.iter().any(|(_, i)| i["kind"] == "engagement"));
    assert!(
        all_ev
            .iter()
            .any(|(_, i)| i["kind"] == "finding" && i["owner"]["id"] == "tomas-novak")
    );
    let ack_id = ack.to_string();
    let ack_item = all_ev
        .iter()
        .find(|(_, i)| {
            i["kind"] == "policy_acknowledgement"
                && i["id"].as_str() == Some(ack_id.as_str())
                && i["owner"]["id"] == "sofia-rossi"
        })
        .map(|(_, i)| i)
        .expect("policy_acknowledgement present in everyone");
    assert_eq!(ack_item["parentId"], json!(ack_policy_id.to_string()));
    assert_eq!(
        all_ev
            .iter()
            .filter(|(g, i)| {
                g == "noDate"
                    && i["kind"] == "control_owner"
                    && i["id"].as_str() == Some(departed_undated_id.as_str())
            })
            .count(),
        1
    );
    assert!(!all_ev.iter().any(|(_, i)| {
        i["kind"] == "control_review" && i["id"].as_str() == Some(departed_undated_id.as_str())
    }));

    // 387-8: Zero foreign-workspace leakage on `everyone`, `no_owner`, and `/api/my-work/{group}`.
    let is_foreign = |item: &Value| {
        item["title"]
            .as_str()
            .is_some_and(|title| title.starts_with("Foreign "))
    };
    assert!(!all_ev.iter().any(|(_, item)| is_foreign(item)));
    assert!(!no_owner_items.iter().any(|(_, item)| is_foreign(item)));
    for path in [
        format!("{MY_WORK}/overdue?scope=everyone"),
        format!("{MY_WORK}/overdue?scope=no_owner"),
        format!("{MY_WORK}/no_date?scope=everyone"),
        format!("{MY_WORK}/no_date?scope=no_owner"),
    ] {
        let (st, page) = call(&app, &path, Some(&priya), None).await;
        assert_eq!(st, StatusCode::OK, "{path}: {page}");
        let items = page["group"]["items"].as_array().unwrap();
        assert!(
            !items.iter().any(is_foreign),
            "foreign leak on {path}: {items:?}"
        );
    }
    let marcus_ctrl_rows: Vec<Value> = items_in(&everyone, "overdue")
        .into_iter()
        .filter(|i| i["kind"] == "control_review" && i["owner"]["id"] == "marcus-owner")
        .collect();
    assert_eq!(marcus_ctrl_rows.len(), 2);
    assert!(
        marcus_ctrl_rows
            .iter()
            .all(|i| i["count"] == 1 && i["canAssignOwner"] == true)
    );
    let rem_verify_id = rem_verify.to_string();
    let rem_active_id = rem_active.to_string();
    let verify_item = all_ev
        .iter()
        .find(|(_, i)| {
            i["kind"] == "remediation_task" && i["id"].as_str() == Some(rem_verify_id.as_str())
        })
        .map(|(_, i)| i)
        .expect("verification task present in everyone");
    assert_eq!(verify_item["primaryAction"], "verify_fix");
    assert!(verify_item.get("canAssignOwner").is_none());
    assert!(verify_item.get("owner").is_none());
    assert!(all_ev.iter().any(|(_, i)| {
        i["kind"] == "remediation_task"
            && i["id"].as_str() == Some(rem_active_id.as_str())
            && i["canAssignOwner"] == true
    }));

    // Comma-separated kind filter works cleanly.
    let (status, filtered) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone&kind=control_review,vendor_review"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    for (_, item) in all_items(&filtered) {
        let k = item["kind"].as_str().unwrap();
        assert!(
            k == "control_review" || k == "vendor_review",
            "unexpected {k}"
        );
    }

    // ComplianceManager without Administrator can read `everyone`/`no_owner`, without admin-only kinds.
    let (status, cm_everyone) =
        call(&app, &format!("{MY_WORK}?scope=everyone"), Some(&cm), None).await;
    assert_eq!(status, StatusCode::OK, "{cm_everyone}");
    assert!(
        !cm_everyone["asked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "connector_attention")
    );

    // Non-operator (`sofia`, `marcus`) sees `mine` with `owner.active` stripped for external role
    // and without `ownerActive` / `canAssignOwner` / `canMoveDueDate`.
    let (status, sofia_mine) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(status, StatusCode::OK, "{sofia_mine}");
    assert_eq!(sofia_mine["scope"], "mine");
    let sofia_item = &items_in(&sofia_mine, "overdue")[0];
    assert_eq!(sofia_item["owner"]["id"], "sofia-rossi");
    assert!(sofia_item["owner"].get("active").is_none());
    assert!(sofia_item.get("ownerActive").is_none());
    assert!(sofia_item.get("canAssignOwner").is_none());
    assert!(sofia_item.get("canMoveDueDate").is_none());

    // Marcus's own `mine` still groups his two overdue control_review rows (`count = 2`).
    let (status, marcus_mine) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_mine}");
    let marcus_grouped = items_in(&marcus_mine, "overdue")
        .into_iter()
        .find(|i| i["kind"] == "control_review")
        .unwrap();
    assert_eq!(marcus_grouped["count"], 2);
    assert!(marcus_grouped.get("canAssignOwner").is_none());

    // Acceptance #4: Non-MANAGE_PROGRAM members receive 403 role_not_allowed on team scopes and bulk routes.
    let assign_body = json!({
        "workspaceId": workspace,
        "memberId": "ignored",
        "requestId": "denied-assign-1",
        "items": [{"kind": "control_review", "id": marcus_ctrl_a.to_string()}],
        "ownerMemberId": "marcus-owner",
    });
    let due_body = json!({
        "workspaceId": workspace,
        "memberId": "ignored",
        "requestId": "denied-due-1",
        "items": [{"kind": "control_review", "id": marcus_ctrl_a.to_string()}],
        "dueOn": ahead(today, 20),
        "reason": "Not permitted.",
    });
    for (label, cookie) in [
        ("participant", &sofia),
        ("tester", &tomas),
        ("reviewer", &ines),
        ("control_owner", &marcus),
        ("contributor", &contrib),
        ("admin_only", &admin_only),
    ] {
        for path in [
            format!("{MY_WORK}?scope=everyone"),
            format!("{MY_WORK}?scope=no_owner"),
            format!("{MY_WORK}/overdue?scope=everyone"),
            format!("{MY_WORK}/overdue?scope=no_owner"),
        ] {
            let (st, err) = call(&app, &path, Some(cookie), None).await;
            assert_eq!(
                (st, err),
                (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"})),
                "{label} on {path}"
            );
        }
        for (path, body) in [(BULK_ASSIGN, &assign_body), (BULK_DUE_DATE, &due_body)] {
            let (st, err) = call(&app, path, Some(cookie), Some(body.clone())).await;
            assert_eq!(
                (st, err),
                (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"})),
                "{label} on {path}"
            );
        }
    }

    // Invalid query parameters return 400 invalid_request.
    for bad in [
        format!("{MY_WORK}?scope=team"),
        format!("{MY_WORK}?kind=not_a_kind"),
        format!("{MY_WORK}?kind=evidence_request,"),
        format!("{MY_WORK}/overdue?scope=team"),
        format!("{MY_WORK}/overdue?kind=nope"),
    ] {
        let (st, err) = call(&app, &bad, Some(&priya), None).await;
        assert_eq!(
            (st, err),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn team_queue_pages_across_more_than_thirty_items() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let _sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;

    let ctrl = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Paging control",
        behind(today, 1),
    )
    .await;
    let mut expected_ids = BTreeSet::new();
    let assignees = ["priya-shah", "marcus-lee", "sofia-rossi"];
    for i in 0..35_u64 {
        let assignee = assignees[(i as usize) % assignees.len()];
        let req_id = seed::evidence_request(
            &pool,
            &workspace,
            ctrl,
            assignee,
            &format!("Paged request {i:02}"),
            behind(today, 1 + (i % 5)),
        )
        .await;
        expected_ids.insert(req_id.to_string());
    }

    let (status, first) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone&kind=evidence_request"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["groups"]["overdue"]["total"], 35);
    let page1_items = items_in(&first, "overdue");
    assert_eq!(page1_items.len(), 30);
    let cursor = first["groups"]["overdue"]["nextCursor"]
        .as_str()
        .expect("nextCursor on page 1");

    // Page 1 from `/api/my-work/overdue` matches `groups.overdue` identically.
    let (status, direct_p1) = call(
        &app,
        &format!("{MY_WORK}/overdue?scope=everyone&kind=evidence_request"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{direct_p1}");
    assert_eq!(direct_p1["scope"], "everyone");
    assert_eq!(direct_p1["group"], first["groups"]["overdue"]);

    // Page 2 returns the remaining 5 items and clears `nextCursor`.
    let (status, page2) = call(
        &app,
        &format!("{MY_WORK}/overdue?scope=everyone&kind=evidence_request&cursor={cursor}"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["scope"], "everyone");
    assert_eq!(page2["group"]["total"], 35);
    let page2_items = page2["group"]["items"].as_array().unwrap();
    assert_eq!(page2_items.len(), 5);
    assert!(page2["group"]["nextCursor"].is_null());

    let mut seen_ids = BTreeSet::new();
    for item in page1_items.iter().chain(page2_items.iter()) {
        assert!(seen_ids.insert(item["id"].as_str().unwrap().to_owned()));
    }
    assert_eq!(seen_ids, expected_ids);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_assign_five_mixed_items_moves_them_to_new_owner_and_is_idempotent() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "marcus-owner",
        &[Preset::ControlOwner],
    )
    .await;
    let _sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let _tomas = sign_in(&pool, &app, &workspace, "tomas-novak", Role::Tester).await;
    let _departed = sign_in(&pool, &app, &workspace, "departed-op", Role::Operator).await;
    let _foreign = sign_in(&pool, &app, &other_workspace, "foreign-op", Role::Operator).await;

    // Seed 5 unowned items across 5 distinct kinds + 1 unowned risk + 1 foreign control.
    let ctrl_id = seed::control(
        &pool,
        &workspace,
        "departed-op",
        "Reassigned control",
        ahead(today, 4),
    )
    .await;
    let er_id = seed::evidence_request(
        &pool,
        &workspace,
        ctrl_id,
        "departed-op",
        "Reassigned evidence request",
        ahead(today, 5),
    )
    .await;
    let rem_id = seed_remediation(
        &pool,
        &workspace,
        "bulk-rem-check",
        "bulk-rem-target",
        "departed-op",
        ahead(today, 6),
    )
    .await;
    let nc_id = create_nonconformity(
        &app,
        &priya,
        &workspace,
        "priya-shah",
        "departed-op",
        "nc-bulk-assign-1",
        "Reassigned corrective action",
        ahead(today, 3),
    )
    .await;
    let vendor_id = seed_vendor_review(
        &pool,
        &workspace,
        "Reassigned Vendor",
        "departed-op",
        ahead(today, 2),
    )
    .await;
    let risk_id = seed::risk(&pool, &workspace, "departed-op", "Reassigned risk").await;
    let foreign_ctrl = seed::control(
        &pool,
        &other_workspace,
        "foreign-op",
        "Foreign control",
        ahead(today, 5),
    )
    .await;

    delete_member(&pool, &workspace, "departed-op").await;

    let five_items = json!([
        {"kind": "control_owner", "id": ctrl_id.to_string()},
        {"kind": "evidence_request", "id": er_id.to_string(), "parentId": ctrl_id.to_string()},
        {"kind": "remediation_task", "id": rem_id.to_string()},
        {"kind": "corrective_action", "id": nc_id},
        {"kind": "vendor_review", "id": vendor_id.to_string()},
    ]);

    // Missing reason when evidence_request is included -> 400 invalid_request.
    let (status, err) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-no-reason",
            "items": five_items,
            "ownerMemberId": "marcus-owner",
        })),
    )
    .await;
    assert_eq!(
        (status, err),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // Ineligible owner role -> 422 (Participant cannot own controls; Tester cannot be ER assignee).
    let (status, err) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-bad-role-1",
            "items": [{"kind": "control_owner", "id": ctrl_id.to_string()}],
            "ownerMemberId": "sofia-rossi",
        })),
    )
    .await;
    assert_eq!(
        (status, err),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "invalid_remediation_owner"})
        )
    );
    let (status, err) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-bad-role-2",
            "items": [{"kind": "evidence_request", "id": er_id.to_string(), "parentId": ctrl_id.to_string()}],
            "ownerMemberId": "tomas-novak",
            "reason": "Testing ineligible ER assignee.",
        })),
    )
    .await;
    assert_eq!(
        (status, err),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "evidence_request_assignee_role_not_allowed"})
        )
    );

    // Cross-workspace item or cross-workspace target owner returns 404 byte-identically to missing ID.
    let (st_foreign_item, body_foreign_item) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-foreign-item",
            "items": [
                {"kind": "control_owner", "id": ctrl_id.to_string()},
                {"kind": "control_review", "id": foreign_ctrl.to_string()},
            ],
            "ownerMemberId": "marcus-owner",
        })),
    )
    .await;
    let (st_missing_item, body_missing_item) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-missing-item",
            "items": [{"kind": "control_review", "id": "99999999"}],
            "ownerMemberId": "marcus-owner",
        })),
    )
    .await;
    assert_eq!(st_foreign_item, StatusCode::NOT_FOUND);
    assert_eq!(
        (st_foreign_item, body_foreign_item),
        (st_missing_item, body_missing_item)
    );

    let (st_foreign_owner, body_foreign_owner) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-foreign-owner",
            "items": [{"kind": "control_owner", "id": ctrl_id.to_string()}],
            "ownerMemberId": "foreign-op",
        })),
    )
    .await;
    assert_eq!(
        (st_foreign_owner, body_foreign_owner),
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    // Acceptance #3 + 387-4: Assign all 5 mixed items to marcus in one call and verify Activity
    // and record-history parity with single-item routes.
    let events_before_five = max_activity_event_id(&pool, &workspace).await;
    let assign_payload = json!({
        "workspaceId": workspace,
        "memberId": "priya-shah",
        "requestId": "bulk-assign-five-1",
        "items": five_items,
        "ownerMemberId": "marcus-owner",
        "reason": "Reassigning departed member's queue to Marcus.",
    });
    let (status, created) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(assign_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["updated"].as_array().unwrap().len(), 5);
    assert_eq!(created["skipped"], json!([]));

    let nc_id_i64 = nc_id.parse::<i64>().unwrap();
    let expected_five_events: Vec<ActivityRow> = vec![
        (
            "control_revised".to_owned(),
            "priya-shah".to_owned(),
            Some(ctrl_id),
            Some(2),
            None,
        ),
        (
            "control_evidence_request_reassigned".to_owned(),
            "priya-shah".to_owned(),
            Some(ctrl_id),
            Some(1),
            None,
        ),
        (
            "nonconformity_revised".to_owned(),
            "priya-shah".to_owned(),
            None,
            None,
            Some(nc_id.clone()),
        ),
    ];
    assert_eq!(
        activity_events_after(&pool, &workspace, events_before_five).await,
        expected_five_events
    );
    let api_five_events = api_activity_after(&app, &priya, events_before_five).await;
    assert_eq!(api_five_events.len(), 3, "{api_five_events:?}");
    assert_eq!(api_five_events[0]["kind"], "control_revised");
    assert_eq!(api_five_events[0]["controlId"], ctrl_id.to_string());
    assert_eq!(api_five_events[0]["controlRevision"], 2);
    assert!(api_five_events[0]["auditItemId"].is_null());
    assert_eq!(
        api_five_events[1]["kind"],
        "control_evidence_request_reassigned"
    );
    assert_eq!(api_five_events[1]["controlId"], ctrl_id.to_string());
    assert_eq!(api_five_events[1]["controlRevision"], 1);
    assert!(api_five_events[1]["auditItemId"].is_null());
    assert_eq!(api_five_events[2]["kind"], "nonconformity_revised");
    assert_eq!(api_five_events[2]["auditItemId"], nc_id);

    // Record-history tables match single-item writes for every reassigned kind.
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, ctrl_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, ER_REASSIGNS_SQL, &workspace, er_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, REM_HIST_SQL, &workspace, rem_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, NC_REVS_SQL, &workspace, nc_id_i64).await,
        2
    );
    assert_eq!(
        count_where(&pool, VENDOR_REVS_SQL, &workspace, vendor_id).await,
        2
    );

    // Exact retry returns 200 OK with the identical result and writes 0 new events or history.
    let events_after_five = max_activity_event_id(&pool, &workspace).await;
    let (status, replayed) = call(&app, BULK_ASSIGN, Some(&priya), Some(assign_payload)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["updated"], created["updated"]);
    assert_eq!(replayed["skipped"], created["skipped"]);
    assert!(
        activity_events_after(&pool, &workspace, events_after_five)
            .await
            .is_empty()
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, ctrl_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, ER_REASSIGNS_SQL, &workspace, er_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, REM_HIST_SQL, &workspace, rem_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, NC_REVS_SQL, &workspace, nc_id_i64).await,
        2
    );
    assert_eq!(
        count_where(&pool, VENDOR_REVS_SQL, &workspace, vendor_id).await,
        2
    );

    // Reusing requestId with a different payload returns 409 request_id_reused.
    let (status, reused) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-five-1",
            "items": [{"kind": "risk_owner", "id": risk_id.to_string()}],
            "ownerMemberId": "marcus-owner",
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // The risk is rated 2 x 4 before its owner changes; the new owner's revision keeps those scores.
    sqlx::query(
        "UPDATE program_risk_revisions
         SET likelihood_score = 2, impact_score = 4, residual_likelihood_score = 1, residual_impact_score = 4
         WHERE workspace_id = $1 AND risk_id = $2 AND revision = 1",
    )
    .bind(&workspace)
    .bind(risk_id)
    .execute(&pool)
    .await
    .unwrap();

    // Assigning a risk_owner WITHOUT `reason` succeeds, writes a risk revision, and writes 0 events.
    let events_before_risk = max_activity_event_id(&pool, &workspace).await;
    let (status, risk_assigned) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-risk-1",
            "items": [{"kind": "risk_owner", "id": risk_id.to_string()}],
            "ownerMemberId": "priya-shah",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk_assigned}");
    assert_eq!(risk_assigned["updated"].as_array().unwrap().len(), 1);
    assert!(
        activity_events_after(&pool, &workspace, events_before_risk)
            .await
            .is_empty()
    );
    let risk_revs = count_where(
        &pool,
        "SELECT COUNT(*) FROM program_risk_revisions
         WHERE workspace_id = $1 AND risk_id = $2 AND revision = 2
           AND owner_member_id = 'priya-shah'
           AND likelihood_score = 2 AND impact_score = 4
           AND residual_likelihood_score = 1 AND residual_impact_score = 4
           AND likelihood = 'low' AND impact = 'high'",
        &workspace,
        risk_id,
    )
    .await;
    assert_eq!(risk_revs, 1, "an owner change keeps the risk's scores");

    // A writer that copies only the bands into a new revision keeps the previous scores while the bands agree.
    sqlx::query(
        "INSERT INTO program_risk_revisions (
             workspace_id, risk_id, revision, title, risk_statement, owner_member_id, active_owner_member_id,
             likelihood, impact, residual_likelihood, residual_impact, treatment_strategy, treatment_rationale,
             annex_a_codes, revised_by_member_id, request_id
         )
         SELECT workspace_id, risk_id, 3, title, risk_statement, owner_member_id, active_owner_member_id,
                likelihood, impact, residual_likelihood, residual_impact, treatment_strategy, treatment_rationale,
                annex_a_codes, revised_by_member_id, 'bands-only-writer'
         FROM program_risk_revisions WHERE workspace_id = $1 AND risk_id = $2 AND revision = 2",
    )
    .bind(&workspace)
    .bind(risk_id)
    .execute(&pool)
    .await
    .unwrap();
    let kept = count_where(
        &pool,
        "SELECT COUNT(*) FROM program_risk_revisions
         WHERE workspace_id = $1 AND risk_id = $2 AND revision = 3
           AND likelihood_score = 2 AND impact_score = 4
           AND residual_likelihood_score = 1 AND residual_impact_score = 4",
        &workspace,
        risk_id,
    )
    .await;
    assert_eq!(kept, 1, "a bands-only revision keeps the previous scores");

    // Every previously unowned item is now gone from `scope=no_owner`.
    let (status, no_owner_after) = call(
        &app,
        &format!("{MY_WORK}?scope=no_owner"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_owner_after}");
    assert!(all_items(&no_owner_after).is_empty(), "{no_owner_after}");

    // All 4 ControlOwner-visible kinds moved into marcus's `mine` queue, and the vendor is owned by marcus in `everyone`.
    let (status, marcus_queue) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_queue}");
    let marcus_pairs: BTreeSet<(String, String)> = all_items(&marcus_queue)
        .into_iter()
        .map(|(_, item)| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    for (kind, id) in [
        ("control_review", ctrl_id.to_string()),
        ("evidence_request", er_id.to_string()),
        ("remediation_task", rem_id.to_string()),
        ("corrective_action", nc_id.clone()),
    ] {
        let key = (kind.to_owned(), id);
        assert!(
            marcus_pairs.contains(&key),
            "missing {key:?} in marcus queue: {marcus_pairs:?}"
        );
    }

    let (status, vendor_queue) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone&kind=vendor_review"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vendor_queue}");
    let vendor_item = &items_in(&vendor_queue, "dueSoon")[0];
    assert_eq!(vendor_item["id"], vendor_id.to_string());
    assert_eq!(vendor_item["owner"]["id"], "marcus-owner");
    assert_eq!(vendor_item["ownerActive"], true);

    // Backing remediation task of the corrective action was synced to marcus-owner.
    let synced_owner: Option<String> = sqlx::query_scalar(
        "SELECT rt.owner_member_id
         FROM nonconformities nc
         JOIN remediation_tasks rt
           ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
         WHERE nc.workspace_id = $1 AND nc.id = $2",
    )
    .bind(&workspace)
    .bind(nc_id.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(synced_owner.as_deref(), Some("marcus-owner"));

    // Already-owned item skips as `unchanged`; submitted ER skips as `not_open`, writing 0 events or history.
    seed::submit_evidence(&pool, &workspace, ctrl_id, er_id, "marcus-owner", today).await;
    let events_before_skips = max_activity_event_id(&pool, &workspace).await;
    let (status, skipped_batch) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-skips-1",
            "items": [
                {"kind": "control_review", "id": ctrl_id.to_string()},
                {"kind": "evidence_request", "id": er_id.to_string(), "parentId": ctrl_id.to_string()},
            ],
            "ownerMemberId": "marcus-owner",
            "reason": "Checking unchanged and not_open skips.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{skipped_batch}");
    assert_eq!(skipped_batch["updated"], json!([]));
    assert_eq!(
        skipped_batch["skipped"],
        json!([
            {"kind": "control_review", "id": ctrl_id.to_string(), "reason": "unchanged"},
            {"kind": "evidence_request", "id": er_id.to_string(), "parentId": ctrl_id.to_string(), "reason": "not_open"},
        ])
    );
    assert!(
        activity_events_after(&pool, &workspace, events_before_skips)
            .await
            .is_empty()
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, ctrl_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, ER_REASSIGNS_SQL, &workspace, er_id).await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_move_due_date_updates_movable_items_and_skips_fixed_schedules() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let claire = sign_in(&pool, &app, &workspace, "claire-op", Role::Operator).await;
    let _foreign = sign_in(&pool, &app, &other_workspace, "foreign-op", Role::Operator).await;
    let foreign_ctrl = seed::control(
        &pool,
        &other_workspace,
        "foreign-op",
        "Foreign due-date control",
        behind(today, 2),
    )
    .await;

    // 1. Movable overdue control_review (no interval, no prior review).
    let movable_ctrl = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Movable control",
        behind(today, 4),
    )
    .await;
    // 2. Fixed-interval overdue control_review (cannot move via definition.nextReviewOn).
    let interval_ctrl = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Interval control",
        behind(today, 3),
    )
    .await;
    sqlx::query(
        "UPDATE program_controls SET review_interval_months = 3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(interval_ctrl)
    .execute(&pool)
    .await
    .unwrap();
    // 3. Previously reviewed control_review whose review decided next_review_on (not movable).
    let reviewed_ctrl = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Reviewed control",
        behind(today, 2),
    )
    .await;
    sqlx::query(
        "INSERT INTO program_control_reviews
             (workspace_id,control_id,revision,outcome,note,sets_next_review,next_review_on,
              reviewed_by_member_id,request_id)
         VALUES ($1,$2,1,'confirmed_unchanged','Prior review',true,$3,'priya-shah','prior-rev-1')",
    )
    .bind(&workspace)
    .bind(reviewed_ctrl)
    .bind(behind(today, 2))
    .execute(&pool)
    .await
    .unwrap();

    // 4. Overdue evidence_request (movable).
    let er_id = seed::evidence_request(
        &pool,
        &workspace,
        movable_ctrl,
        "priya-shah",
        "Movable ER",
        behind(today, 5),
    )
    .await;
    // 5. Overdue corrective_action (movable).
    let nc_id = create_nonconformity(
        &app,
        &priya,
        &workspace,
        "priya-shah",
        "priya-shah",
        "nc-bulk-due-1",
        "Movable corrective action",
        behind(today, 3),
    )
    .await;
    // 6. Overdue remediation_task (due date is fixed -> refused with 400).
    let rem_id = seed_remediation(
        &pool,
        &workspace,
        "due-rem-check",
        "due-rem-target",
        "priya-shah",
        behind(today, 2),
    )
    .await;

    // Verify `canMoveDueDate` flags in `GET /api/my-work?scope=everyone`.
    let (status, before) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before}");
    let overdue = items_in(&before, "overdue");
    let flag_for = |kind: &str, id: &str| -> bool {
        overdue
            .iter()
            .find(|i| i["kind"] == kind && i["id"] == id)
            .and_then(|i| i.get("canMoveDueDate"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    assert!(flag_for("control_review", &movable_ctrl.to_string()));
    assert!(!flag_for("control_review", &interval_ctrl.to_string()));
    assert!(!flag_for("control_review", &reviewed_ctrl.to_string()));
    assert!(flag_for("evidence_request", &er_id.to_string()));
    assert!(flag_for("corrective_action", &nc_id));
    assert!(!flag_for("remediation_task", &rem_id.to_string()));

    // Past due date -> 400 invalid_due_date.
    let (status, err) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "due-past-1",
            "items": [{"kind": "control_review", "id": movable_ctrl.to_string()}],
            "dueOn": behind(today, 1),
            "reason": "Past dates must be rejected.",
        })),
    )
    .await;
    assert_eq!(
        (status, err),
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_due_date"})
        )
    );

    // Unsupported kind (`remediation_task`) -> 400 invalid_request.
    let (status, err) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "due-rem-refused",
            "items": [{"kind": "remediation_task", "id": rem_id.to_string()}],
            "dueOn": ahead(today, 20),
            "reason": "Remediation due dates are fixed.",
        })),
    )
    .await;
    assert_eq!(
        (status, err),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // 387-8: Cross-workspace item returns 404 byte-identically to missing ID.
    let (st_foreign, body_foreign) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "due-foreign-item",
            "items": [{"kind": "control_review", "id": foreign_ctrl.to_string()}],
            "dueOn": ahead(today, 20),
            "reason": "Cross-workspace refusal check.",
        })),
    )
    .await;
    let (st_missing, body_missing) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "due-missing-item",
            "items": [{"kind": "control_review", "id": "99999999"}],
            "dueOn": ahead(today, 20),
            "reason": "Missing ID refusal check.",
        })),
    )
    .await;
    assert_eq!(st_foreign, StatusCode::NOT_FOUND);
    assert_eq!(body_foreign, json!({"error": "not_found"}));
    assert_eq!((st_foreign, body_foreign), (st_missing, body_missing));

    // Move due date across all 5 supported-kind items: 3 updated, 2 skipped as `not_movable`.
    let events_before_due = max_activity_event_id(&pool, &workspace).await;
    let target_date = ahead(today, 20);
    let move_payload = json!({
        "workspaceId": workspace,
        "memberId": "priya-shah",
        "requestId": "bulk-due-move-1",
        "items": [
            {"kind": "evidence_request", "id": er_id.to_string(), "parentId": movable_ctrl.to_string()},
            {"kind": "corrective_action", "id": nc_id},
            {"kind": "control_review", "id": movable_ctrl.to_string()},
            {"kind": "control_review", "id": interval_ctrl.to_string()},
            {"kind": "control_review", "id": reviewed_ctrl.to_string()},
        ],
        "dueOn": target_date,
        "reason": "Aligned deadlines with audit kickoff.",
    });
    let (status, created) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(move_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created["updated"],
        json!([
            {"kind": "evidence_request", "id": er_id.to_string(), "parentId": movable_ctrl.to_string()},
            {"kind": "corrective_action", "id": nc_id},
            {"kind": "control_review", "id": movable_ctrl.to_string()},
        ])
    );
    assert_eq!(
        created["skipped"],
        json!([
            {"kind": "control_review", "id": interval_ctrl.to_string(), "reason": "not_movable"},
            {"kind": "control_review", "id": reviewed_ctrl.to_string(), "reason": "not_movable"},
        ])
    );

    // 387-4: Verify Activity and record-history parity for due-date changes.
    let nc_id_i64 = nc_id.parse::<i64>().unwrap();
    let due_change_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id
         FROM control_evidence_request_due_changes
         WHERE workspace_id = $1 AND control_id = $2 AND evidence_request_id = $3
           AND to_due_on = $4",
    )
    .bind(&workspace)
    .bind(movable_ctrl)
    .bind(er_id)
    .bind(target_date)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(due_change_ids.len(), 1);
    let change_id = due_change_ids[0];
    assert_eq!(
        count_where(&pool, NC_REVS_SQL, &workspace, nc_id_i64).await,
        2
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, movable_ctrl).await,
        1
    );
    let skipped_ctrl_revs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM program_control_revisions
         WHERE workspace_id = $1 AND control_id = ANY($2)",
    )
    .bind(&workspace)
    .bind([interval_ctrl, reviewed_ctrl].as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(skipped_ctrl_revs, 0);

    let expected_due_events: Vec<ActivityRow> = vec![
        (
            "control_evidence_request_due_date_changed".to_owned(),
            "priya-shah".to_owned(),
            Some(movable_ctrl),
            Some(1),
            Some(change_id.to_string()),
        ),
        (
            "nonconformity_revised".to_owned(),
            "priya-shah".to_owned(),
            None,
            None,
            Some(nc_id.clone()),
        ),
        (
            "control_revised".to_owned(),
            "priya-shah".to_owned(),
            Some(movable_ctrl),
            Some(2),
            None,
        ),
    ];
    assert_eq!(
        activity_events_after(&pool, &workspace, events_before_due).await,
        expected_due_events
    );
    let api_due_events = api_activity_after(&app, &priya, events_before_due).await;
    assert_eq!(api_due_events.len(), 3, "{api_due_events:?}");
    assert_eq!(
        api_due_events[0]["kind"],
        "control_evidence_request_due_date_changed"
    );
    assert_eq!(api_due_events[0]["controlId"], movable_ctrl.to_string());
    assert_eq!(api_due_events[0]["controlRevision"], 1);
    assert_eq!(api_due_events[0]["auditItemId"], change_id.to_string());
    assert_eq!(api_due_events[1]["kind"], "nonconformity_revised");
    assert_eq!(api_due_events[1]["auditItemId"], nc_id);
    assert_eq!(api_due_events[2]["kind"], "control_revised");
    assert_eq!(api_due_events[2]["controlId"], movable_ctrl.to_string());
    assert_eq!(api_due_events[2]["controlRevision"], 2);

    // Exact retry returns 200 OK and writes 0 new access_events or history rows.
    let events_after_due = max_activity_event_id(&pool, &workspace).await;
    let (status, replayed) = call(&app, BULK_DUE_DATE, Some(&priya), Some(move_payload)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["updated"], created["updated"]);
    assert_eq!(replayed["skipped"], created["skipped"]);
    assert!(
        activity_events_after(&pool, &workspace, events_after_due)
            .await
            .is_empty()
    );
    assert_eq!(
        count_where(&pool, ER_DUE_CHANGES_SQL, &workspace, er_id).await,
        1
    );
    assert_eq!(
        count_where(&pool, NC_REVS_SQL, &workspace, nc_id_i64).await,
        2
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, movable_ctrl).await,
        1
    );

    // All-skipped due-date batch writes 0 new access_events or revision rows.
    let events_before_due_skips = max_activity_event_id(&pool, &workspace).await;
    let (status, due_skips) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-due-all-skipped-1",
            "items": [
                {"kind": "control_review", "id": interval_ctrl.to_string()},
                {"kind": "control_review", "id": movable_ctrl.to_string()},
            ],
            "dueOn": target_date,
            "reason": "No-op due date batch.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{due_skips}");
    assert_eq!(due_skips["updated"], json!([]));
    assert_eq!(
        due_skips["skipped"],
        json!([
            {"kind": "control_review", "id": interval_ctrl.to_string(), "reason": "not_movable"},
            {"kind": "control_review", "id": movable_ctrl.to_string(), "reason": "unchanged"},
        ])
    );
    assert!(
        activity_events_after(&pool, &workspace, events_before_due_skips)
            .await
            .is_empty()
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, movable_ctrl).await,
        1
    );

    let (status, reused) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-due-move-1",
            "items": [{"kind": "control_review", "id": movable_ctrl.to_string()}],
            "dueOn": ahead(today, 25),
            "reason": "Different date.",
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // 387-8: Cross-action requestId reuse (`assign-owner` -> `due-date`) returns 409.
    let (status, assign_seed) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "cross-action-req-1",
            "items": [{"kind": "control_review", "id": movable_ctrl.to_string()}],
            "ownerMemberId": "priya-shah",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assign_seed}");
    let (status, cross_action) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "cross-action-req-1",
            "items": [{"kind": "control_review", "id": movable_ctrl.to_string()}],
            "dueOn": ahead(today, 22),
            "reason": "Reusing assign-owner requestId on due-date.",
        })),
    )
    .await;
    assert_eq!(
        (status, cross_action),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Verify all 3 moved items landed in `upcoming` with `dueOn == target_date`.
    let (status, after) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    let upcoming = items_in(&after, "upcoming");
    for (kind, id) in [
        ("evidence_request", er_id.to_string()),
        ("corrective_action", nc_id.clone()),
        ("control_review", movable_ctrl.to_string()),
    ] {
        let item = upcoming
            .iter()
            .find(|i| i["kind"] == kind && i["id"] == id)
            .unwrap_or_else(|| panic!("expected ({kind}, {id}) in upcoming: {upcoming:?}"));
        assert_eq!(item["dueOn"], json!(target_date));
    }

    // Verify backing remediation_tasks.due_on synced for the corrective action.
    let synced_due: Option<NaiveDate> = sqlx::query_scalar(
        "SELECT rt.due_on
         FROM nonconformities nc
         JOIN remediation_tasks rt
           ON (rt.workspace_id, rt.id) = (nc.workspace_id, nc.remediation_task_id)
         WHERE nc.workspace_id = $1 AND nc.id = $2",
    )
    .bind(&workspace)
    .bind(nc_id_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(synced_due, Some(target_date));

    // 387-8: Cross-member same requestId isolation (Claire reuses Priya's requestId -> 201).
    let claire_date = ahead(today, 25);
    let (status, claire_created) = call(
        &app,
        BULK_DUE_DATE,
        Some(&claire),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "claire-op",
            "requestId": "bulk-due-move-1",
            "items": [{"kind": "control_review", "id": movable_ctrl.to_string()}],
            "dueOn": claire_date,
            "reason": "Independent operator with same requestId.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{claire_created}");
    assert_eq!(
        claire_created["updated"],
        json!([{"kind": "control_review", "id": movable_ctrl.to_string()}])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_control_review_uses_effective_interval_and_strips_transient_keys() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _marcus = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "marcus-owner",
        &[Preset::ControlOwner],
    )
    .await;

    // Control C starts with review_interval_months = NULL, receives a 6-month interval via PUT,
    // and is reviewed without sets_next_review -> not movable.
    let ctrl_c = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Control C",
        behind(today, 4),
    )
    .await;
    let (status, body) = put_json(
        &app,
        &format!("/api/controls/{ctrl_c}/review-interval"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "intervalMonths": 6,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, review_body) = call(
        &app,
        &format!("/api/controls/{ctrl_c}/reviews"),
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "review-ctrl-c-1",
            "expectedRevision": 2,
            "outcome": "confirmed_unchanged",
            "note": "Routine six-month review.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{review_body}");

    // Control D starts with review_interval_months = 12 and a legacy rev 2 (no reviewIntervalMonths),
    // then clears its interval via PUT (rev 3 carries previousReviewIntervalMonths: 12) -> movable,
    // and rev 4 strips previousReviewIntervalMonths.
    let ctrl_d = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Control D",
        behind(today, 3),
    )
    .await;
    sqlx::query(
        "UPDATE program_controls SET review_interval_months = 12
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(ctrl_d)
    .execute(&pool)
    .await
    .unwrap();
    insert_legacy_rev2(
        &pool,
        &workspace,
        ctrl_d,
        "Control D",
        behind(today, 3),
        "legacy-rev-d",
    )
    .await;
    let (status, body) = put_json(
        &app,
        &format!("/api/controls/{ctrl_d}/review-interval"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "intervalMonths": null,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rev3_d = control_rev_definition(&pool, &workspace, ctrl_d, 3).await;
    assert_eq!(rev3_d["reviewIntervalMonths"], Value::Null);
    assert_eq!(rev3_d["previousReviewIntervalMonths"], json!(12));

    // Control E has a legacy rev 2 then sets an interval via PUT (rev 3 carries
    // previousReviewIntervalMonths: null) so bulk assign-owner is verified to strip it on rev 4.
    let ctrl_e = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Control E",
        ahead(today, 10),
    )
    .await;
    insert_legacy_rev2(
        &pool,
        &workspace,
        ctrl_e,
        "Control E",
        ahead(today, 10),
        "legacy-rev-e",
    )
    .await;
    let (status, body) = put_json(
        &app,
        &format!("/api/controls/{ctrl_e}/review-interval"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "intervalMonths": 6,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rev3_e = control_rev_definition(&pool, &workspace, ctrl_e, 3).await;
    assert!(
        rev3_e
            .as_object()
            .unwrap()
            .contains_key("previousReviewIntervalMonths")
    );

    // Check `canMoveDueDate` flags in `GET /api/my-work?scope=everyone`.
    let (status, queue_before) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{queue_before}");
    let all_before = all_items(&queue_before);
    let ctrl_c_id = ctrl_c.to_string();
    let ctrl_d_id = ctrl_d.to_string();
    let item_c = all_before
        .iter()
        .find(|(_, i)| {
            i["kind"] == "control_review" && i["id"].as_str() == Some(ctrl_c_id.as_str())
        })
        .map(|(_, i)| i)
        .expect("Control C present in everyone");
    assert!(
        !item_c
            .get("canMoveDueDate")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "Control C with effective 6-month interval must not be movable: {item_c}"
    );
    let item_d = all_before
        .iter()
        .find(|(_, i)| {
            i["kind"] == "control_review" && i["id"].as_str() == Some(ctrl_d_id.as_str())
        })
        .map(|(_, i)| i)
        .expect("Control D present in everyone");
    assert_eq!(item_d["canMoveDueDate"], true);

    // Bulk due-date skips Control C (`not_movable`) and updates Control D, normalizing rev 4 JSONB.
    let target_date = ahead(today, 21);
    let (status, outcome) = call(
        &app,
        BULK_DUE_DATE,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-due-effective-interval-1",
            "items": [
                {"kind": "control_review", "id": ctrl_c.to_string()},
                {"kind": "control_review", "id": ctrl_d.to_string()},
            ],
            "dueOn": target_date,
            "reason": "Verify effective reviewIntervalMonths.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(
        outcome["updated"],
        json!([{"kind": "control_review", "id": ctrl_d.to_string()}])
    );
    assert_eq!(
        outcome["skipped"],
        json!([{"kind": "control_review", "id": ctrl_c.to_string(), "reason": "not_movable"}])
    );

    let (status, queue_after) = call(
        &app,
        &format!("{MY_WORK}?scope=everyone"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{queue_after}");
    let updated_d = items_in(&queue_after, "upcoming")
        .into_iter()
        .find(|i| i["kind"] == "control_review" && i["id"].as_str() == Some(ctrl_d_id.as_str()))
        .expect("Control D moved to upcoming");
    assert_eq!(updated_d["dueOn"], json!(target_date));

    let rev4_d = control_rev_definition(&pool, &workspace, ctrl_d, 4).await;
    let rev4_d_obj = rev4_d.as_object().unwrap();
    assert_eq!(rev4_d_obj.get("reviewIntervalMonths"), Some(&Value::Null));
    assert!(!rev4_d_obj.contains_key("previousReviewIntervalMonths"));

    // Bulk assign-owner on Control E also strips transient `previousReviewIntervalMonths`.
    let (status, assign_e) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "bulk-assign-strip-prev-interval-1",
            "items": [{"kind": "control_review", "id": ctrl_e.to_string()}],
            "ownerMemberId": "marcus-owner",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assign_e}");
    assert_eq!(
        assign_e["updated"],
        json!([{"kind": "control_review", "id": ctrl_e.to_string()}])
    );
    let rev4_e = control_rev_definition(&pool, &workspace, ctrl_e, 4).await;
    let rev4_e_obj = rev4_e.as_object().unwrap();
    assert_eq!(
        rev4_e_obj.get("ownerMemberId"),
        Some(&json!("marcus-owner"))
    );
    assert_eq!(rev4_e_obj.get("reviewIntervalMonths"), Some(&json!(6)));
    assert!(!rev4_e_obj.contains_key("previousReviewIntervalMonths"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_assign_deduplicates_co_selected_vendor_and_control_rows() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _departed = sign_in(&pool, &app, &workspace, "departed-op", Role::Operator).await;

    let vendor_id = seed_vendor_review(
        &pool,
        &workspace,
        "Co-Selected Vendor",
        "departed-op",
        behind(today, 3),
    )
    .await;
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              certificate_name, certificate_expires_on, decision)
         VALUES ($1, $2, 1, $3, 'priya-shah', 'SOC 2 Type II', $4, 'continue')",
    )
    .bind(&workspace)
    .bind(vendor_id)
    .bind(behind(today, 10))
    .bind(ahead(today, 3))
    .execute(&pool)
    .await
    .unwrap();
    let ctrl_id = seed::control(
        &pool,
        &workspace,
        "departed-op",
        "Co-Selected Control",
        behind(today, 2),
    )
    .await;
    delete_member(&pool, &workspace, "departed-op").await;

    // Confirm the vendor surfaces as both `vendor_review` and `vendor_certificate` in `no_owner`.
    let (status, no_owner) = call(
        &app,
        &format!("{MY_WORK}?scope=no_owner"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_owner}");
    let pairs: BTreeSet<(String, String)> = all_items(&no_owner)
        .into_iter()
        .map(|(_, i)| {
            (
                i["kind"].as_str().unwrap().to_owned(),
                i["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let vid = vendor_id.to_string();
    assert!(pairs.contains(&("vendor_review".to_owned(), vid.clone())));
    assert!(pairs.contains(&("vendor_certificate".to_owned(), vid)));

    // Submit both vendor rows and both control kinds in one batch -> 4 updated, 1 revision each.
    let items = json!([
        {"kind": "vendor_review", "id": vendor_id.to_string()},
        {"kind": "vendor_certificate", "id": vendor_id.to_string()},
        {"kind": "control_review", "id": ctrl_id.to_string()},
        {"kind": "control_owner", "id": ctrl_id.to_string()},
    ]);
    let events_before = max_activity_event_id(&pool, &workspace).await;
    let (status, first) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "co-selected-1",
            "items": items,
            "ownerMemberId": "priya-shah",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["updated"], items);
    assert_eq!(first["skipped"], json!([]));
    assert_eq!(
        count_where(&pool, VENDOR_REVS_SQL, &workspace, vendor_id).await,
        2
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, ctrl_id).await,
        1
    );
    assert_eq!(
        activity_events_after(&pool, &workspace, events_before).await,
        vec![(
            "control_revised".to_owned(),
            "priya-shah".to_owned(),
            Some(ctrl_id),
            Some(2),
            None,
        )]
    );

    // Repeating when already owned reports every co-selected key as `unchanged` and writes nothing.
    let events_before_repeat = max_activity_event_id(&pool, &workspace).await;
    let (status, repeat) = call(
        &app,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "co-selected-repeat-1",
            "items": items,
            "ownerMemberId": "priya-shah",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{repeat}");
    assert_eq!(repeat["updated"], json!([]));
    assert_eq!(
        repeat["skipped"],
        json!([
            {"kind": "vendor_review", "id": vendor_id.to_string(), "reason": "unchanged"},
            {"kind": "vendor_certificate", "id": vendor_id.to_string(), "reason": "unchanged"},
            {"kind": "control_review", "id": ctrl_id.to_string(), "reason": "unchanged"},
            {"kind": "control_owner", "id": ctrl_id.to_string(), "reason": "unchanged"},
        ])
    );
    assert!(
        activity_events_after(&pool, &workspace, events_before_repeat)
            .await
            .is_empty()
    );
    assert_eq!(
        count_where(&pool, VENDOR_REVS_SQL, &workspace, vendor_id).await,
        2
    );
    assert_eq!(
        count_where(&pool, CTRL_REVS_SQL, &workspace, ctrl_id).await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_owner_excludes_active_owners_for_setup_policy_risk_acceptance_and_expired_exception() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let _marcus = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "marcus-owner",
        &[Preset::ControlOwner],
    )
    .await;
    let _alex = sign_in_with_presets(
        &pool,
        &app,
        &workspace,
        "alex-admin",
        &[Preset::Administrator],
    )
    .await;

    // 1. Policy-carrying starter control owned by active ControlOwner (`marcus-owner`).
    let (status, activated) = call(
        &app,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "activate-soc2-387-6",
            "active": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");
    let required_policies = catalogue::required_policies("aicpa-soc2-security", "2017");
    let carrier_entry = required_policies[0].starter_control.as_str();
    let shipped = library::require_valid().unwrap();
    let (status, adopted) = call(
        &app,
        "/api/starter-controls/adoptions",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "adopt-carrier-387-6",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": [carrier_entry],
            "ownerMemberId": "marcus-owner",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let carrier_ctrl_id: i64 = sqlx::query_scalar(
        "SELECT control_id
         FROM control_adoption_entries
         WHERE workspace_id = $1 AND library_entry_id = $2",
    )
    .bind(&workspace)
    .bind(carrier_entry)
    .fetch_one(&pool)
    .await
    .unwrap();

    // 2. Accepted risk past review date owned by active Administrator (`alex-admin`).
    let risk_id = seed::risk(
        &pool,
        &workspace,
        "alex-admin",
        "Accepted active-owner risk",
    )
    .await;
    let acceptance_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risk_acceptances
             (workspace_id, risk_id, risk_revision, reason_code, reason, review_on,
              proposed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'RESIDUAL_RISK_WITHIN_APPETITE', 'Within appetite', $3,
                 'alex-admin', 'ra-387-6')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(risk_id)
    .bind(behind(today, 2))
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_risk_acceptance_decisions
             (workspace_id, risk_id, acceptance_id, decision, reason,
              decided_by_member_id, request_id)
         VALUES ($1, $2, $3, 'approved', 'Approved acceptance', 'priya-shah', 'rad-387-6')",
    )
    .bind(&workspace)
    .bind(risk_id)
    .bind(acceptance_id)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Expired exception owned by active ControlOwner (`marcus-owner`).
    let expired_exc_id = seed::exception(
        &pool,
        &workspace,
        "Expired active-owner exception",
        11,
        "marcus-owner",
        "9 days",
        "-3 days",
    )
    .await;
    seed::approve(&pool, &workspace, expired_exc_id).await;

    // None of the three actively owned items appear in `scope=no_owner`.
    let (status, no_owner) = call(
        &app,
        &format!("{MY_WORK}?scope=no_owner"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{no_owner}");
    assert!(all_items(&no_owner).is_empty(), "{no_owner}");

    // All three appear in `scope=everyone` with `ownerActive: true`.
    let (status, everyone) = call(
        &app,
        &format!(
            "{MY_WORK}?scope=everyone&kind=setup_policy,risk_acceptance_review,expired_exception"
        ),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{everyone}");
    let items = all_items(&everyone);
    for (kind, id, expected_owner) in [
        ("setup_policy", carrier_ctrl_id.to_string(), "marcus-owner"),
        ("risk_acceptance_review", risk_id.to_string(), "alex-admin"),
        (
            "expired_exception",
            expired_exc_id.to_string(),
            "marcus-owner",
        ),
    ] {
        let item = items
            .iter()
            .find(|(_, i)| i["kind"] == kind && i["id"] == id)
            .map(|(_, i)| i)
            .unwrap_or_else(|| panic!("expected ({kind}, {id}) in everyone: {items:?}"));
        assert_eq!(item["ownerActive"], true, "{item}");
        assert_eq!(item["owner"]["id"], expected_owner, "{item}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_assign_refuses_github_org_remediation_from_non_current_installation() {
    let pool = pool().await;
    let key = github_installation::test_rsa_key();
    let workspace = access::random_token().unwrap();
    let app_1001 = github_installation::app_with_github(&pool, &workspace, &key, Some(1001));
    let app_2002 = github_installation::app_with_github(&pool, &workspace, &key, Some(2002));
    let app_none = github_installation::app_with_github(&pool, &workspace, &key, None);
    let priya = sign_in(&pool, &app_1001, &workspace, "priya-shah", Role::Operator).await;
    let _marcus = sign_in(&pool, &app_1001, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;
    let [org_rule, ..] = ORGANIZATION_RULES;

    github_installation::record_github_check(
        &pool,
        &workspace,
        "org-1001-check",
        org_rule,
        "9001",
        "northwind",
        "failed",
        &format!("{today}T00:00:00Z"),
        Some(1001),
    )
    .await;

    let (status, task) = call(
        &app_1001,
        "/api/remediations",
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "open-org-1001-task",
            "sourceKind": "connector_check",
            "sourceId": "org-1001-check",
            "ownerMemberId": "priya-shah",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let task_id = task["id"].as_str().unwrap().to_owned();
    let task_id_i64 = task_id.parse::<i64>().unwrap();
    let history_before = count_where(&pool, REM_HIST_SQL, &workspace, task_id_i64).await;

    // Missing task baseline for byte-identical 404 comparison.
    let (st_missing, body_missing) = call(
        &app_none,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "gh-org-missing-baseline",
            "items": [{"kind": "remediation_task", "id": "99999999"}],
            "ownerMemberId": "marcus-lee",
        })),
    )
    .await;
    assert_eq!(st_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_missing, json!({"error": "not_found"}));

    // Neither a workspace without a GitHub installation nor one on installation 2002 can assign it.
    for (label, router, req_id) in [
        ("no_installation", &app_none, "gh-org-no-inst"),
        ("other_installation", &app_2002, "gh-org-inst-2002"),
    ] {
        let (st, body) = call(
            router,
            BULK_ASSIGN,
            Some(&priya),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya-shah",
                "requestId": req_id,
                "items": [{"kind": "remediation_task", "id": task_id}],
                "ownerMemberId": "marcus-lee",
            })),
        )
        .await;
        assert_eq!(st, st_missing, "{label}");
        assert_eq!(body, body_missing, "{label}");
    }

    // Owner and remediation task history remain completely untouched.
    let owner_after_refusal: Option<String> = sqlx::query_scalar(
        "SELECT owner_member_id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_id_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner_after_refusal.as_deref(), Some("priya-shah"));
    assert_eq!(
        count_where(&pool, REM_HIST_SQL, &workspace, task_id_i64).await,
        history_before
    );

    // On the matching installation 1001, bulk assignment succeeds and appends history.
    let (status, assigned) = call(
        &app_1001,
        BULK_ASSIGN,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "gh-org-inst-1001-ok",
            "items": [{"kind": "remediation_task", "id": task_id}],
            "ownerMemberId": "marcus-lee",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assigned}");
    assert_eq!(
        assigned["updated"],
        json!([{"kind": "remediation_task", "id": task_id}])
    );
    let owner_after_ok: Option<String> = sqlx::query_scalar(
        "SELECT owner_member_id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_id_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner_after_ok.as_deref(), Some("marcus-lee"));
    assert_eq!(
        count_where(&pool, REM_HIST_SQL, &workspace, task_id_i64).await,
        history_before + 1
    );
}
