use std::collections::BTreeSet;

use super::*;

const BULK_ASSIGN: &str = "/api/my-work/bulk/assign-owner";
const BULK_DUE_DATE: &str = "/api/my-work/bulk/due-date";
const OVERDUE_EVIDENCE: &str = "/api/workspace/readiness/evidence-requests";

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
    ["overdue", "dueSoon", "upcoming", "waiting", "noDate"]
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
    let today = today(&pool).await;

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

    // Orphaned control, risk, corrective action, and vendor owned by departed-op.
    let departed_ctrl = seed::control(
        &pool,
        &workspace,
        "departed-op",
        "Departed control",
        ahead(today, 10),
    )
    .await;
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
    let _ack = seed::acknowledgement(&pool, &workspace, "sofia-rossi", "InfoSec Policy").await;

    // Revoke departed-op so their items become unowned.
    delete_member(&pool, &workspace, "departed-op").await;

    // Acceptance #1: `no_owner` lists exactly the 6 open items without an eligible active owner
    // (and zero setup_step / engagement / finding / acknowledgement items).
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
    let no_owner_pairs: BTreeSet<(String, String)> = all_items(&no_owner)
        .into_iter()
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
        ("control_owner", departed_ctrl.to_string()),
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
    let no_owner_total: i64 = ["overdue", "dueSoon", "upcoming", "waiting", "noDate"]
        .into_iter()
        .map(|g| no_owner["groups"][g]["total"].as_i64().unwrap())
        .sum();
    assert_eq!(no_owner_total, 6);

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
    assert!(
        all_ev.iter().any(
            |(_, i)| i["kind"] == "policy_acknowledgement" && i["owner"]["id"] == "sofia-rossi"
        )
    );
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

    // Acceptance #3: Assign all 5 mixed items to marcus in one call!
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

    // Exact retry returns 200 OK with the identical result.
    let (status, replayed) = call(&app, BULK_ASSIGN, Some(&priya), Some(assign_payload)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["updated"], created["updated"]);
    assert_eq!(replayed["skipped"], created["skipped"]);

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

    // Assigning a risk_owner WITHOUT `reason` succeeds (reason is optional when no ER is included).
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

    // Already-owned item skips as `unchanged`; submitted ER skips as `not_open`.
    seed::submit_evidence(&pool, &workspace, ctrl_id, er_id, "marcus-owner", today).await;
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_move_due_date_updates_movable_items_and_skips_fixed_schedules() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;

    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;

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

    // Move due date across all 5 supported-kind items: 3 updated, 2 skipped as `not_movable`.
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

    // Exact retry returns 200 OK; reused requestId with different dueOn returns 409.
    let (status, replayed) = call(&app, BULK_DUE_DATE, Some(&priya), Some(move_payload)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["updated"], created["updated"]);
    assert_eq!(replayed["skipped"], created["skipped"]);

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
    .bind(nc_id.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(synced_due, Some(target_date));
}
