use super::*;
use crate::control_register::tests::sign_in_for;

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
