use std::path::Path;

use axum::{Router, http::StatusCode};
use open_compliance_core::{
    capabilities::{Capability, Preset},
    notification_events::{NotificationCategory, NotificationEventKind, RecipientScope},
};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as DbJson};

use super::*;
use crate::access::{AccessPolicy, Role};

#[derive(Debug, sqlx::FromRow)]
struct OutboxRow {
    id: i64,
    event_kind: String,
    category: String,
    dedupe_key: String,
    batch_key: Option<String>,
    actor_member_id: Option<String>,
    target_kind: String,
    target_id: String,
    target_title: String,
    link_path: String,
    recipient_scope: DbJson<RecipientScope>,
    payload: DbJson<Value>,
}

async fn outbox_rows(pool: &PgPool, workspace: &str) -> Vec<OutboxRow> {
    sqlx::query_as(
        "SELECT id, event_kind, category, dedupe_key, batch_key, actor_member_id,
                target_kind, target_id, target_title, link_path, recipient_scope, payload
         FROM notification_events
         WHERE workspace_id = $1
         ORDER BY id ASC",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn sign_in_presets(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(app, pool, workspace, member, Role::Operator, None).await;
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

async fn seed_check(pool: &PgPool, workspace: &str, id: &str, title: &str) {
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, 'Fixture', 'northwind/payments-api', '2026-01-12T10:00:00Z', 'passed', 'Fixture')",
    )
    .bind(workspace)
    .bind(id)
    .bind(title)
    .execute(pool)
    .await
    .unwrap();
}

async fn grant_check(pool: &PgPool, workspace: &str, member: &str, check_id: &str) {
    sqlx::query(
        "INSERT INTO review_grants (workspace_id, member_id, check_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id, check_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(member)
    .bind(check_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn active_engagement_reviewers(
    pool: &PgPool,
    workspace: &str,
    engagement_id: &str,
) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT member_id FROM audit_engagement_reviewers
         WHERE workspace_id = $1 AND engagement_id = $2 AND removed_at IS NULL
         ORDER BY member_id ASC",
    )
    .bind(workspace)
    .bind(engagement_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_follow_up_and_invite_events_and_turn_state() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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

    let operator = sign_in_presets(
        &app,
        &pool,
        &workspace,
        "manager",
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let auditor_a = sign_in(&app, &pool, &workspace, "auditor-a", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let other_auditor = sign_in(
        &app,
        &pool,
        &workspace,
        "other-auditor",
        Role::Reviewer,
        None,
    )
    .await;

    seed_check(&pool, &workspace, "chk-eng-1", "Change approval policy").await;
    let check_sel = check_selection(&app, &operator, "chk-eng-1").await;

    // 1. Create engagement without an initial reviewer: no invitation event yet.
    let (status, eng1) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-1-create",
            "title": "SOC 2 Type II Q1",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [check_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng1}");
    let eng1_id = eng1["id"].as_str().unwrap().to_owned();
    assert!(outbox_rows(&pool, &workspace).await.is_empty());

    // 2. Invite existing reviewer auditor-a -> exactly 1 engagement_access event targeting auditor-a.
    let invite_path = format!("{ENGAGEMENTS}/{eng1_id}/reviewers");
    let invite_a_body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "inv-a-1",
        "person": { "kind": "member", "memberId": "auditor-a" },
    });
    let (status, invited_a) =
        call(&app, &invite_path, &operator, Some(invite_a_body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{invited_a}");

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 1, "inviting auditor-a must record 1 event");
    assert!(rows[0].id > 0);
    assert!(!rows[0].dedupe_key.is_empty());
    assert_eq!(
        rows[0].event_kind,
        NotificationEventKind::EngagementAccess.as_str()
    );
    assert_eq!(
        rows[0].category,
        NotificationCategory::EngagementAccess.as_str()
    );
    assert_eq!(rows[0].actor_member_id.as_deref(), Some("manager"));
    assert_eq!(rows[0].target_kind, "audit_engagement");
    assert_eq!(rows[0].target_id, eng1_id);
    assert_eq!(rows[0].target_title, "SOC 2 Type II Q1");
    assert_eq!(
        rows[0].link_path,
        format!("/audits/engagements?engagement={eng1_id}")
    );
    assert_eq!(
        rows[0].recipient_scope.0,
        RecipientScope::members(["auditor-a"])
    );
    assert_eq!(rows[0].batch_key, None);

    // Repeating the same invite request records no second event.
    let (status, _) = call(&app, &invite_path, &operator, Some(invite_a_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 1);

    // 3. Invite a brand-new reviewer (auditor-b) -> 1 event targeting auditor-b only.
    let invite_b_body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "inv-b-1",
        "person": {
            "kind": "new",
            "newMemberId": "auditor-b",
            "displayName": "Nadia Patel",
            "contactEmail": "nadia@audit.example",
        },
        "lead": false,
    });
    let (status, invited_b) =
        call(&app, &invite_path, &operator, Some(invite_b_body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{invited_b}");
    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[1].event_kind,
        NotificationEventKind::EngagementAccess.as_str()
    );
    assert_eq!(
        rows[1].recipient_scope.0,
        RecipientScope::members(["auditor-b"])
    );

    // Promoting an already-active reviewer to lead does not emit a duplicate invite event.
    let promote_b_body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "inv-b-lead",
        "person": { "kind": "member", "memberId": "auditor-b" },
        "lead": true,
    });
    let (status, _) = call(&app, &invite_path, &operator, Some(promote_b_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 2);

    // Removing and re-inviting auditor-b records 1 fresh engagement_access event.
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng1_id}/reviewers/auditor-b/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        &invite_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "inv-b-reinvite",
            "person": { "kind": "member", "memberId": "auditor-b" },
            "lead": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows[2].event_kind,
        NotificationEventKind::EngagementAccess.as_str()
    );
    assert_eq!(
        rows[2].recipient_scope.0,
        RecipientScope::members(["auditor-b"])
    );

    // Creating a second engagement with initial reviewerMemberId also records 1 invite event.
    let eng2_body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "eng-2-create",
        "title": "ISO 27001 Surveillance",
        "periodFrom": "2026-01-01",
        "periodUntil": "2026-02-01",
        "accessStartsOn": "2026-01-01",
        "accessEndsOn": "2999-12-31",
        "reviewerMemberId": "other-auditor",
        "selections": [check_sel],
    });
    let (status, eng2) = call(&app, ENGAGEMENTS, &operator, Some(eng2_body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{eng2}");
    let eng2_id = eng2["id"].as_str().unwrap().to_owned();
    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows[3].event_kind,
        NotificationEventKind::EngagementAccess.as_str()
    );
    assert_eq!(rows[3].target_id, eng2_id);
    assert_eq!(
        rows[3].recipient_scope.0,
        RecipientScope::members(["other-auditor"])
    );
    // Replaying engagement creation records no duplicate event.
    let (status, _) = call(&app, ENGAGEMENTS, &operator, Some(eng2_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 4);

    // Release eng1 so auditor-a can open follow-ups.
    release(&app, &operator, &eng1).await;

    // 4. Recording a disposition must NOT emit a follow-up notification event.
    let feedback_path = format!("{ENGAGEMENTS}/{eng1_id}/feedback");
    let (status, disp) = call(
        &app,
        &feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "disp-1",
            "action": "disposition",
            "selection": check_sel,
            "disposition": "follow_up_requested",
            "rationale": "Need change ticket link.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{disp}");
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 4);

    // 5. Auditor opens a follow-up -> 1 auditor_follow_up event to ProgramManagement;
    //    thread response reports turnState = waiting_on_operator.
    let open_body = json!({
        "workspaceId": workspace,
        "memberId": "auditor-a",
        "requestId": "fu-open-1",
        "action": "follow_up",
        "selection": check_sel,
        "prompt": "Please attach the deployment approval record.",
    });
    let (status, opened) = call(&app, &feedback_path, &auditor_a, Some(open_body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    let fu_id = opened["id"].as_str().unwrap().to_owned();
    let thread_path = format!("{feedback_path}/{fu_id}");

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 5);
    assert_eq!(
        rows[4].event_kind,
        NotificationEventKind::AuditorFollowUp.as_str()
    );
    assert_eq!(
        rows[4].category,
        NotificationCategory::AuditorFollowUps.as_str()
    );
    assert_eq!(rows[4].actor_member_id.as_deref(), Some("auditor-a"));
    assert_eq!(rows[4].target_id, fu_id);
    assert_eq!(rows[4].target_title, "SOC 2 Type II Q1");
    assert_eq!(
        rows[4].link_path,
        format!("/audits/engagements?engagement={eng1_id}&followUp={fu_id}")
    );
    assert_eq!(
        rows[4].recipient_scope.0,
        RecipientScope::capability(Capability::ProgramManagement)
    );
    assert_eq!(rows[4].payload.0["turnState"], "waiting_on_operator");

    // Idempotent replay of open emits nothing extra.
    let (status, _) = call(&app, &feedback_path, &auditor_a, Some(open_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 5);

    let (status, page_open) = call(&app, &feedback_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{page_open}");
    assert_eq!(page_open["followUpStates"][&fu_id], "waiting_on_operator");

    let (status, thread_open) = call(&app, &thread_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{thread_open}");
    assert_eq!(thread_open["resolved"], false);
    assert_eq!(thread_open["answered"], false);
    assert_eq!(thread_open["turnState"], "waiting_on_operator");
    assert_eq!(thread_open["entries"], json!([]));

    // 6. Operator answers twice (including a sourceReference on PR #585's code path) -> each
    //    records 1 auditor_reply to eng1's invited reviewers only; turnState moves to
    //    waiting_on_reviewer.
    let reply1_body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "fu-reply-1",
        "action": "response",
        "followUpId": fu_id,
        "note": "First reply: attached ticket CHG-101.",
        "sourceReference": "CHG-101",
    });
    let (status, reply1) = call(&app, &feedback_path, &operator, Some(reply1_body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{reply1}");
    let reply1_id = reply1["id"].as_str().unwrap().to_owned();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 6);
    assert_eq!(
        rows[5].event_kind,
        NotificationEventKind::AuditorReply.as_str()
    );
    assert_eq!(
        rows[5].category,
        NotificationCategory::AuditorFollowUps.as_str()
    );
    assert_eq!(rows[5].actor_member_id.as_deref(), Some("manager"));
    assert_eq!(rows[5].target_id, fu_id);
    assert_eq!(
        rows[5].link_path,
        format!("/audits/engagements?engagement={eng1_id}&followUp={fu_id}")
    );
    assert_eq!(
        rows[5].recipient_scope.0,
        RecipientScope::engagement_reviewers(&eng1_id)
    );
    assert_eq!(rows[5].payload.0["turnState"], "waiting_on_reviewer");

    // Verify that the engagement_reviewers scope includes only eng1's invited reviewers, never outsider or other-auditor.
    let eng1_reviewers = active_engagement_reviewers(&pool, &workspace, &eng1_id).await;
    assert_eq!(eng1_reviewers, vec!["auditor-a", "auditor-b"]);
    assert!(!eng1_reviewers.contains(&"outsider".to_owned()));
    assert!(!eng1_reviewers.contains(&"other-auditor".to_owned()));

    // Replay of reply1 emits nothing extra.
    let (status, _) = call(&app, &feedback_path, &operator, Some(reply1_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 6);

    let (status, reply2) = call(
        &app,
        &feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "fu-reply-2",
            "action": "response",
            "followUpId": fu_id,
            "note": "Second reply: added approver sign-off timestamp.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply2}");
    let reply2_id = reply2["id"].as_str().unwrap().to_owned();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 7);

    let (status, page_answered) = call(&app, &feedback_path, &auditor_a, None).await;
    assert_eq!(status, StatusCode::OK, "{page_answered}");
    assert_eq!(
        page_answered["followUpStates"][&fu_id],
        "waiting_on_reviewer"
    );

    let (status, thread_answered) = call(&app, &thread_path, &auditor_a, None).await;
    assert_eq!(status, StatusCode::OK, "{thread_answered}");
    assert_eq!(thread_answered["resolved"], false);
    assert_eq!(thread_answered["answered"], true);
    assert_eq!(thread_answered["turnState"], "waiting_on_reviewer");
    let entries = thread_answered["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["id"], reply2_id);
    assert_eq!(entries[1]["id"], reply1_id);

    // 7. Auditor resolves -> 1 auditor_resolved event to ProgramManagement;
    //    turnState moves to resolved.
    let resolve_body = json!({
        "workspaceId": workspace,
        "memberId": "auditor-a",
        "requestId": "fu-resolve-1",
        "action": "resolution",
        "followUpId": fu_id,
        "note": "Confirmed deployment approval.",
    });
    let (status, resolution) =
        call(&app, &feedback_path, &auditor_a, Some(resolve_body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{resolution}");
    let resolution_id = resolution["id"].as_str().unwrap().to_owned();

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), 8);
    assert_eq!(
        rows[7].event_kind,
        NotificationEventKind::AuditorResolved.as_str()
    );
    assert_eq!(
        rows[7].category,
        NotificationCategory::AuditorFollowUps.as_str()
    );
    assert_eq!(rows[7].actor_member_id.as_deref(), Some("auditor-a"));
    assert_eq!(rows[7].target_id, fu_id);
    assert_eq!(
        rows[7].recipient_scope.0,
        RecipientScope::capability(Capability::ProgramManagement)
    );
    assert_eq!(rows[7].payload.0["turnState"], "resolved");

    // Replay of resolution emits nothing extra.
    let (status, _) = call(&app, &feedback_path, &auditor_a, Some(resolve_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 8);

    let (status, page_resolved) = call(&app, &feedback_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{page_resolved}");
    assert_eq!(page_resolved["followUpStates"][&fu_id], "resolved");

    let (status, thread_resolved) = call(&app, &thread_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{thread_resolved}");
    assert_eq!(thread_resolved["resolved"], true);
    assert_eq!(thread_resolved["answered"], true);
    assert_eq!(thread_resolved["turnState"], "resolved");
    let entries = thread_resolved["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["id"], resolution_id);
    assert_eq!(entries[0]["kind"], "resolution");
    assert_eq!(entries[1]["id"], reply2_id);
    assert_eq!(entries[2]["id"], reply1_id);

    // 8. Refused actions record NO notification events.
    let count_before_refusals = outbox_rows(&pool, &workspace).await.len();

    // Uninvited reviewer (outsider) refused on eng1 -> 404.
    let (status, _) = call(
        &app,
        &feedback_path,
        &outsider,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "outsider",
            "requestId": "outsider-open",
            "action": "follow_up",
            "selection": check_sel,
            "prompt": "Should be refused.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Other engagement's reviewer refused on eng1 -> 404.
    let (status, _) = call(
        &app,
        &feedback_path,
        &other_auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "other-auditor",
            "requestId": "other-open",
            "action": "follow_up",
            "selection": check_sel,
            "prompt": "Should be refused.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Operator cannot open a follow-up -> 403.
    let (status, _) = call(
        &app,
        &feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "op-open-refused",
            "action": "follow_up",
            "selection": check_sel,
            "prompt": "Operators cannot open follow-ups.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Reviewer cannot post an operator response -> 403.
    let (status, _) = call(
        &app,
        &feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "rev-reply-refused",
            "action": "response",
            "followUpId": fu_id,
            "note": "Reviewers cannot post responses.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Late reply after resolution -> 409 follow_up_resolved.
    let (status, _) = call(
        &app,
        &feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "late-reply-refused",
            "action": "response",
            "followUpId": fu_id,
            "note": "Too late.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Non-operator cannot invite a reviewer -> 403.
    let (status, _) = call(
        &app,
        &invite_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "rev-invite-refused",
            "person": { "kind": "member", "memberId": "outsider" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Complete engagement, then refuse inviting a reviewer or opening a follow-up -> 409.
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng1_id}/complete"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(
        &app,
        &invite_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "inv-completed-refused",
            "person": { "kind": "member", "memberId": "outsider" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before_refusals,
        "refused actions must record no notification events"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_level_follow_up_events_recipients_turn_state_and_refusals() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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

    let operator = sign_in_presets(
        &app,
        &pool,
        &workspace,
        "manager",
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let auditor_eng = sign_in(&app, &pool, &workspace, "auditor-eng", Role::Reviewer, None).await;
    let standalone_auditor = sign_in(
        &app,
        &pool,
        &workspace,
        "standalone-auditor",
        Role::Reviewer,
        None,
    )
    .await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;

    seed_check(&pool, &workspace, "chk-shared", "Branch protection").await;
    seed_check(&pool, &workspace, "chk-standalone", "Database backups").await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-shared").await;
    grant_check(&pool, &workspace, "standalone-auditor", "chk-standalone").await;

    // Share chk-shared in a released engagement with auditor-eng only (outsider is not invited).
    let shared_sel = check_selection(&app, &operator, "chk-shared").await;
    let shared_digest = shared_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, eng) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "chk-eng-create",
            "title": "Q2 Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [shared_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng).await;

    // Initial invite event from engagement creation with reviewerMemberId.
    let base_count = outbox_rows(&pool, &workspace).await.len();
    assert_eq!(base_count, 1);

    // --- Part A: Check-level follow-up on engagement-shared check ---
    let open_path = "/api/checks/chk-shared/review/follow-ups";
    let open_body = json!({
        "workspaceId": workspace,
        "memberId": "auditor-eng",
        "evidenceRevisionDigest": shared_digest,
        "requestId": "chk-fu-open-1",
        "prompt": "Provide branch protection rule history.",
    });
    let (status, opened) = call(&app, open_path, &auditor_eng, Some(open_body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    let fu_id = opened["followUps"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(opened["followUps"][0]["status"], "open");

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), base_count + 1);
    let ev_open = &rows[base_count];
    assert_eq!(
        ev_open.event_kind,
        NotificationEventKind::AuditorFollowUp.as_str()
    );
    assert_eq!(
        ev_open.category,
        NotificationCategory::AuditorFollowUps.as_str()
    );
    assert_eq!(ev_open.actor_member_id.as_deref(), Some("auditor-eng"));
    assert_eq!(ev_open.target_kind, "check_review_follow_up");
    assert_eq!(ev_open.target_id, fu_id);
    assert_eq!(ev_open.target_title, "Branch protection");
    assert_eq!(
        ev_open.link_path,
        format!("/evidence?check=chk-shared&followUp={fu_id}")
    );
    assert_eq!(
        ev_open.recipient_scope.0,
        RecipientScope::capability(Capability::ProgramManagement)
    );
    assert_eq!(ev_open.payload.0["turnState"], "waiting_on_operator");

    // Replay emits nothing extra.
    let (status, _) = call(&app, open_path, &auditor_eng, Some(open_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), base_count + 1);

    // Operator responds -> 1 auditor_reply event targeting eng_id's invited reviewers only.
    let respond_path = format!("{open_path}/{fu_id}/responses");
    let respond_body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "evidenceRevisionDigest": shared_digest,
        "requestId": "chk-fu-resp-1",
        "note": "Exported rule history to evidence bundle.",
    });
    let (status, responded) =
        call(&app, &respond_path, &operator, Some(respond_body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{responded}");
    assert_eq!(responded["followUps"][0]["status"], "responded");

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), base_count + 2);
    let ev_reply = &rows[base_count + 1];
    assert_eq!(
        ev_reply.event_kind,
        NotificationEventKind::AuditorReply.as_str()
    );
    assert_eq!(ev_reply.actor_member_id.as_deref(), Some("manager"));
    assert_eq!(ev_reply.target_id, fu_id);
    assert_eq!(
        ev_reply.recipient_scope.0,
        RecipientScope::engagement_reviewers(&eng_id)
    );
    assert_eq!(ev_reply.payload.0["turnState"], "waiting_on_reviewer");
    assert!(
        !active_engagement_reviewers(&pool, &workspace, &eng_id)
            .await
            .contains(&"outsider".to_owned())
    );

    // Replay of respond emits nothing extra.
    let (status, _) = call(&app, &respond_path, &operator, Some(respond_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), base_count + 2);

    // Auditor resolves -> 1 auditor_resolved event to ProgramManagement.
    let resolve_path = format!("{open_path}/{fu_id}/resolve");
    let resolve_body = json!({
        "workspaceId": workspace,
        "memberId": "auditor-eng",
        "evidenceRevisionDigest": shared_digest,
        "requestId": "chk-fu-res-1",
        "resolutionNote": "Verified branch protection settings.",
    });
    let (status, resolved) = call(
        &app,
        &resolve_path,
        &auditor_eng,
        Some(resolve_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["followUps"][0]["status"], "resolved");

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), base_count + 3);
    let ev_res = &rows[base_count + 2];
    assert_eq!(
        ev_res.event_kind,
        NotificationEventKind::AuditorResolved.as_str()
    );
    assert_eq!(ev_res.actor_member_id.as_deref(), Some("auditor-eng"));
    assert_eq!(ev_res.target_id, fu_id);
    assert_eq!(
        ev_res.recipient_scope.0,
        RecipientScope::capability(Capability::ProgramManagement)
    );
    assert_eq!(ev_res.payload.0["turnState"], "resolved");

    // Replay of resolve emits nothing extra.
    let (status, _) = call(&app, &resolve_path, &auditor_eng, Some(resolve_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), base_count + 3);

    // --- Part B: Standalone check review grant (no engagement) ---
    let standalone_sel = check_selection(&app, &operator, "chk-standalone").await;
    let standalone_digest = standalone_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let standalone_open = "/api/checks/chk-standalone/review/follow-ups";
    let (status, s_opened) = call(
        &app,
        standalone_open,
        &standalone_auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "standalone-auditor",
            "evidenceRevisionDigest": standalone_digest,
            "requestId": "s-open-1",
            "prompt": "Confirm backup restore drill date.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{s_opened}");
    let s_fu_id = s_opened["followUps"][0]["id"].as_str().unwrap().to_owned();

    let (status, _) = call(
        &app,
        &format!("{standalone_open}/{s_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": standalone_digest,
            "requestId": "s-resp-1",
            "note": "Completed on 2026-01-10.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(
        &app,
        &format!("{standalone_open}/{s_fu_id}/resolve"),
        &standalone_auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "standalone-auditor",
            "evidenceRevisionDigest": standalone_digest,
            "requestId": "s-res-1",
            "resolutionNote": "Drill confirmed.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), base_count + 6);
    assert_eq!(
        rows[base_count + 3].recipient_scope.0,
        RecipientScope::capability(Capability::ProgramManagement)
    );
    assert_eq!(
        rows[base_count + 4].event_kind,
        NotificationEventKind::AuditorReply.as_str()
    );
    assert_eq!(
        rows[base_count + 4].recipient_scope.0,
        RecipientScope::members(["standalone-auditor"])
    );
    assert_eq!(
        rows[base_count + 5].recipient_scope.0,
        RecipientScope::capability(Capability::ProgramManagement)
    );

    // If a standalone reviewer's grant is revoked before the operator answers, no reply event is
    // recorded for that uninvited reviewer.
    let (status, s2_opened) = call(
        &app,
        standalone_open,
        &standalone_auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "standalone-auditor",
            "evidenceRevisionDigest": standalone_digest,
            "requestId": "s-open-2",
            "prompt": "Confirm backup encryption key rotation.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{s2_opened}");
    let s2_fu_id = s2_opened["followUps"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), base_count + 7);

    sqlx::query(
        "DELETE FROM review_grants WHERE workspace_id = $1 AND member_id = $2 AND check_id = $3",
    )
    .bind(&workspace)
    .bind("standalone-auditor")
    .bind("chk-standalone")
    .execute(&pool)
    .await
    .unwrap();

    let (status, _) = call(
        &app,
        &format!("{standalone_open}/{s2_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": standalone_digest,
            "requestId": "s-resp-2",
            "note": "Keys rotate annually.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        base_count + 7,
        "reply to a reviewer whose check grant was revoked must emit no notification event"
    );

    // --- Part C: Refused check-level actions record NO notification events ---
    let count_before_refusals = outbox_rows(&pool, &workspace).await.len();

    // Uninvited outsider trying to open follow-up on chk-shared -> 404.
    let (status, _) = call(
        &app,
        open_path,
        &outsider,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "outsider",
            "evidenceRevisionDigest": shared_digest,
            "requestId": "outsider-chk-open",
            "prompt": "Should fail.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Operator trying to open check follow-up -> 403.
    let (status, _) = call(
        &app,
        open_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": shared_digest,
            "requestId": "op-chk-open",
            "prompt": "Should fail.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Reviewer trying to answer check follow-up -> 403.
    let (status, _) = call(
        &app,
        &respond_path,
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": shared_digest,
            "requestId": "rev-chk-resp",
            "note": "Should fail.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Answering already-resolved check follow-up -> 409 follow_up_resolved.
    let (status, _) = call(
        &app,
        &respond_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": shared_digest,
            "requestId": "late-chk-resp",
            "note": "Too late.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Invalid observation ID -> 400 invalid_observation.
    let (status, _) = call(
        &app,
        open_path,
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": shared_digest,
            "requestId": "bad-obs-open",
            "observationId": "nonexistent-obs",
            "prompt": "Should fail.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before_refusals,
        "refused check-level actions must record no notification events"
    );
}
