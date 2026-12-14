use super::github_installation::{app_with_github, record_github_check, test_rsa_key};
use super::*;
use crate::{
    control_register::tests::sign_in_for,
    github_tests::rules::{BRANCH_PROTECTED, ORGANIZATION_RULES},
};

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

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    set_presets(pool, workspace, member, presets).await;
    cookie
}

pub(super) async fn seed_check(pool: &PgPool, workspace: &str, check_id: &str, title: &str) {
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, 'Synthetic review fixture', 'northwind/payments', '2026-01-01T00:00:00Z',
                 'passed', 'Approval before merge')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(title)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, $2, $3, 'Review', 'Reviewed final commit', '2026-01-01T00:00:00Z', 'Synthetic')",
    )
    .bind(workspace)
    .bind(format!("{check_id}-obs"))
    .bind(check_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn open_follow_up(
    app: &Router,
    workspace: &str,
    check_id: &str,
    auditor: (&str, &str),
    request_id: &str,
    prompt: &str,
) -> (String, String) {
    let (status, review) = call(
        app,
        &format!("/api/checks/{check_id}/review"),
        Some(auditor.1),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, opened) = call(
        app,
        &format!("/api/checks/{check_id}/review/follow-ups"),
        Some(auditor.1),
        Some(json!({
            "workspaceId": workspace,
            "memberId": auditor.0,
            "evidenceRevisionDigest": digest,
            "requestId": request_id,
            "prompt": prompt,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    let id = opened["followUps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["prompt"] == prompt && entry["evidenceRevisionDigest"] == digest)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    (id, digest)
}

fn follow_up_items(body: &Value) -> Vec<&Value> {
    body["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "review_follow_up")
        .collect()
}

fn all_follow_up_items(body: &Value) -> Vec<&Value> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| body["groups"][group]["items"].as_array().unwrap().iter())
    .filter(|item| item["kind"] == "review_follow_up")
    .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn open_review_follow_ups_appear_in_waiting_and_leave_on_response_resolve_or_supersede() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let today = today(&pool).await;
    let manager = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "priya",
        &[Preset::ComplianceManager],
    )
    .await;
    seed_check(&pool, &workspace, "change-approval", "Change approval").await;
    let auditor = sign_in_for(
        &pool,
        &app,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("change-approval"),
    )
    .await;

    let (fu1, digest) = open_follow_up(
        &app,
        &workspace,
        "change-approval",
        ("auditor", &auditor),
        "fu-1",
        "Provide the change ticket.",
    )
    .await;
    let (fu2, _) = open_follow_up(
        &app,
        &workspace,
        "change-approval",
        ("auditor", &auditor),
        "fu-2",
        "Confirm emergency rollback approval.",
    )
    .await;
    // Backdate fu2 so waiting ordering (oldest waitingSince first) is verified directly.
    sqlx::query(
        "UPDATE review_follow_ups
         SET requested_at = statement_timestamp() - interval '3 days'
         WHERE workspace_id = $1 AND id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&fu2)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = follow_up_items(&body);
    assert_eq!(items.len(), 2, "{body}");
    assert_eq!(items[0]["id"], fu2.as_str());
    assert_eq!(items[0]["waitingSince"], json!(behind(today, 3)));
    assert_eq!(items[1]["id"], fu1.as_str());
    assert_eq!(items[1]["primaryAction"], "respond");
    assert_eq!(items[1]["parentId"], Value::Null);
    assert_eq!(items[1]["revision"], Value::Null);
    assert_eq!(items[1]["checkId"], "change-approval");
    assert_eq!(items[1]["evidenceRevisionDigest"], digest.as_str());
    assert_eq!(items[1]["title"], "Change approval");
    assert_eq!(items[1]["detail"], "Provide the change ticket.");
    assert_eq!(items[1]["dueOn"], Value::Null);
    assert_eq!(items[1]["waitingSince"], json!(today));
    assert_eq!(items[1]["count"], 1);

    // 1. Responding to fu1 removes it immediately from My work while leaving fu2 open.
    let (status, responded) = call(
        &app,
        &format!("/api/checks/change-approval/review/follow-ups/{fu1}/responses"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "evidenceRevisionDigest": digest,
            "requestId": "resp-1",
            "note": "Change ticket CHG-411 attached.",
            "sourceReference": "CHG-411",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{responded}");
    let (status, after_respond) = call(&app, MY_WORK, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{after_respond}");
    let remaining: Vec<&str> = follow_up_items(&after_respond)
        .into_iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(remaining, [fu2.as_str()], "{after_respond}");

    // 2. Resolving fu2 removes it immediately from My work even without a response.
    let (status, resolved) = call(
        &app,
        &format!("/api/checks/change-approval/review/follow-ups/{fu2}/resolve"),
        Some(&auditor),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "evidenceRevisionDigest": digest,
            "requestId": "resolve-2",
            "resolutionNote": "Verified during walkthrough.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    let (status, after_resolve) = call(&app, MY_WORK, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{after_resolve}");
    assert!(all_follow_up_items(&after_resolve).is_empty());

    // 3. A follow-up superseded by a newer check evidence revision is excluded from My work.
    let (fu3, _) = open_follow_up(
        &app,
        &workspace,
        "change-approval",
        ("auditor", &auditor),
        "fu-3",
        "Confirm previous evidence before revision.",
    )
    .await;
    let (_, before_supersede) = call(&app, MY_WORK, Some(&manager), None).await;
    assert_eq!(
        follow_up_items(&before_supersede)
            .into_iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [fu3.as_str()]
    );
    sqlx::query(
        "UPDATE observations SET detail = 'Revised evidence for final commit'
         WHERE workspace_id = $1 AND id = 'change-approval-obs'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, review_after) = call(
        &app,
        "/api/checks/change-approval/review",
        Some(&auditor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review_after}");
    assert!(
        review_after["followUps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == fu3.as_str() && entry["status"] == "superseded"),
        "{review_after}"
    );
    let (status, after_supersede) = call(&app, MY_WORK, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{after_supersede}");
    assert!(all_follow_up_items(&after_supersede).is_empty());
    let (status, waiting_page) = call(&app, "/api/my-work/waiting", Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{waiting_page}");
    assert!(
        waiting_page["group"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["kind"] != "review_follow_up"),
        "{waiting_page}"
    );

    // Opening a fresh follow-up on the new evidence revision appears normally.
    let (fu4, new_digest) = open_follow_up(
        &app,
        &workspace,
        "change-approval",
        ("auditor", &auditor),
        "fu-4",
        "Confirm revised commit evidence.",
    )
    .await;
    assert_ne!(new_digest, digest);
    let (_, with_new) = call(&app, MY_WORK, Some(&manager), None).await;
    let current = follow_up_items(&with_new);
    assert_eq!(current.len(), 1, "{with_new}");
    assert_eq!(current[0]["id"], fu4.as_str());
    assert_eq!(current[0]["evidenceRevisionDigest"], new_digest.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_follow_ups_honor_role_capabilities_and_workspace_isolation() {
    let pool = pool().await;
    let app = app(&pool, None);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();

    let manager_a = sign_in_presets(
        &pool,
        &app,
        &ws_a,
        "manager-a",
        &[Preset::ComplianceManager],
    )
    .await;
    let unchanged_a = sign_in(&pool, &app, &ws_a, "unchanged-a", Role::Operator).await;
    let admin_a = sign_in_presets(&pool, &app, &ws_a, "admin-a", &[Preset::Administrator]).await;
    let owner_a = sign_in_presets(&pool, &app, &ws_a, "owner-a", &[Preset::ControlOwner]).await;
    let contrib_a = sign_in_presets(&pool, &app, &ws_a, "contrib-a", &[Preset::Contributor]).await;
    seed_check(&pool, &ws_a, "check-a", "Workspace A check").await;
    let auditor_a = sign_in_for(
        &pool,
        &app,
        &ws_a,
        "auditor-a",
        Role::Reviewer,
        Some("check-a"),
    )
    .await;
    let tester_a = sign_in(&pool, &app, &ws_a, "tester-a", Role::Tester).await;
    let participant_a = sign_in(&pool, &app, &ws_a, "staff-a", Role::Participant).await;

    let manager_b = sign_in_presets(
        &pool,
        &app,
        &ws_b,
        "manager-b",
        &[Preset::ComplianceManager],
    )
    .await;
    seed_check(&pool, &ws_b, "check-b", "Workspace B check").await;
    let auditor_b = sign_in_for(
        &pool,
        &app,
        &ws_b,
        "auditor-b",
        Role::Reviewer,
        Some("check-b"),
    )
    .await;

    let (fu_a, _) = open_follow_up(
        &app,
        &ws_a,
        "check-a",
        ("auditor-a", &auditor_a),
        "fu-a",
        "Workspace A question.",
    )
    .await;
    let (fu_b, _) = open_follow_up(
        &app,
        &ws_b,
        "check-b",
        ("auditor-b", &auditor_b),
        "fu-b",
        "Workspace B question.",
    )
    .await;

    // Admitted roles see only their own workspace's follow-up.
    for (label, cookie, expected_id, expected_check) in [
        ("manager_a", &manager_a, fu_a.as_str(), "check-a"),
        ("unchanged_a", &unchanged_a, fu_a.as_str(), "check-a"),
        ("manager_b", &manager_b, fu_b.as_str(), "check-b"),
    ] {
        let (status, body) = call(&app, MY_WORK, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{label}: {body}");
        let items = all_follow_up_items(&body);
        assert_eq!(items.len(), 1, "{label}: {body}");
        assert_eq!(items[0]["id"], expected_id, "{label}");
        assert_eq!(items[0]["checkId"], expected_check, "{label}");
    }

    // Roles/presets without MANAGE_PROGRAM never see review_follow_up items or kind in `asked`.
    for (label, cookie) in [
        ("admin_a", &admin_a),
        ("owner_a", &owner_a),
        ("contrib_a", &contrib_a),
        ("auditor_a", &auditor_a),
        ("tester_a", &tester_a),
        ("participant_a", &participant_a),
    ] {
        let (status, body) = call(&app, MY_WORK, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{label}: {body}");
        assert!(all_follow_up_items(&body).is_empty(), "{label}: {body}");
        assert!(
            !body["asked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|kind| kind == "review_follow_up"),
            "{label}: {body}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_follow_ups_scope_github_organization_checks_to_the_current_installation() {
    let pool = pool().await;
    let key = test_rsa_key();
    let workspace = access::random_token().unwrap();
    let app_a = app_with_github(&pool, &workspace, &key, Some(101));
    let app_b = app_with_github(&pool, &workspace, &key, Some(202));
    let app_none = app_with_github(&pool, &workspace, &key, None);
    let manager = sign_in_presets(
        &pool,
        &app_a,
        &workspace,
        "priya",
        &[Preset::ComplianceManager],
    )
    .await;
    let [org_2fa, ..] = ORGANIZATION_RULES;
    let checked_at = format!("{}T09:00:00Z", behind(today(&pool).await, 1));

    record_github_check(
        &pool,
        &workspace,
        "org-fu-101",
        org_2fa,
        "9001",
        "northwind",
        "failed",
        &checked_at,
        Some(101),
    )
    .await;
    record_github_check(
        &pool,
        &workspace,
        "repo-fu",
        BRANCH_PROTECTED,
        "5001",
        "northwind/api",
        "failed",
        &checked_at,
        None,
    )
    .await;

    let auditor = sign_in_for(
        &pool,
        &app_a,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("org-fu-101"),
    )
    .await;
    seed::grant_check(&pool, &workspace, "auditor", "repo-fu").await;

    let (org_fu, _) = open_follow_up(
        &app_a,
        &workspace,
        "org-fu-101",
        ("auditor", &auditor),
        "org-fu-req",
        "Explain org 2FA exemption.",
    )
    .await;
    let (repo_fu, _) = open_follow_up(
        &app_a,
        &workspace,
        "repo-fu",
        ("auditor", &auditor),
        "repo-fu-req",
        "Explain branch protection finding.",
    )
    .await;

    let check_ids = |body: &Value| -> Vec<String> {
        let mut ids: Vec<String> = follow_up_items(body)
            .into_iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    };

    // On installation 101, both the org follow-up and repo follow-up appear.
    let (status, work_a) = call(&app_a, MY_WORK, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{work_a}");
    let mut expected_both = vec![org_fu.clone(), repo_fu.clone()];
    expected_both.sort();
    assert_eq!(check_ids(&work_a), expected_both, "{work_a}");

    // On installation 202 or without GitHub, only the repository follow-up remains.
    for (label, router) in [("installation 202", &app_b), ("no installation", &app_none)] {
        let (status, work) = call(router, MY_WORK, Some(&manager), None).await;
        assert_eq!(status, StatusCode::OK, "{label}: {work}");
        assert_eq!(check_ids(&work), [repo_fu.as_str()], "{label}: {work}");
    }
}
