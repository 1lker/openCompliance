use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_core::{
    capabilities::{Capability, Preset},
    notification_events::{NotificationCategory, NotificationEventKind, RecipientScope},
};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Json as DbJson};
use tower::ServiceExt;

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

async fn call_put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::put(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn withdraw_check(
    app: &Router,
    operator: &str,
    workspace: &str,
    engagement_id: &str,
    check_id: &str,
    digest: &str,
    request_id: &str,
) {
    let path =
        format!("{ENGAGEMENTS}/{engagement_id}/checks/{check_id}/revisions/{digest}/withdraw");
    let (status, body) = call(
        app,
        &path,
        operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": request_id,
            "reason": "Withdrawn for scope review",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn set_export_restrictions(
    app: &Router,
    operator: &str,
    workspace: &str,
    engagement_id: &str,
    classes: &[&str],
) {
    let path = format!("{ENGAGEMENTS}/{engagement_id}/export-restrictions");
    let (status, body) = call_put(
        app,
        &path,
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "restrictedExportClasses": classes,
            "reason": "Restrict unredacted check receipts",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn expire_engagement_window(pool: &PgPool, workspace: &str, engagement_id: &str) {
    sqlx::query(
        "UPDATE audit_engagements
         SET access_starts_on = (now() AT TIME ZONE 'UTC')::date - 10,
             access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(engagement_id)
    .execute(pool)
    .await
    .unwrap();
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
    seed_check(
        &pool,
        &workspace,
        "chk-eng-w",
        "Temporary deployment log check",
    )
    .await;
    let check_sel = check_selection(&app, &operator, "chk-eng-1").await;
    let withdrawn_sel = check_selection(&app, &operator, "chk-eng-w").await;
    let withdrawn_digest = withdrawn_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Create draft engagement without an initial reviewer: no invitation event yet.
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
            "selections": [check_sel, withdrawn_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng1}");
    let eng1_id = eng1["id"].as_str().unwrap().to_owned();
    assert!(outbox_rows(&pool, &workspace).await.is_empty());

    // 2. Invite existing reviewer auditor-a while eng1 is still a draft -> 0 events until release.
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
    assert!(
        outbox_rows(&pool, &workspace).await.is_empty(),
        "inviting a reviewer on an unreleased draft engagement must record 0 events"
    );

    // Release eng1 -> exactly 1 engagement_access event targeting auditor-a.
    release(&app, &operator, &eng1).await;

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(
        rows.len(),
        1,
        "releasing eng1 must record 1 invite event for auditor-a"
    );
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

    // Replaying release records no duplicate invite event.
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng1_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 1);

    // Repeating the same invite request after release records no second event.
    let (status, _) = call(&app, &invite_path, &operator, Some(invite_a_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 1);

    // 3. Invite a brand-new reviewer (auditor-b) after release -> 1 event targeting auditor-b only.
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

    // Replaying the kind="new" invite request returns 200 OK with 0 additional outbox rows.
    let (status, replayed_b) = call(&app, &invite_path, &operator, Some(invite_b_body)).await;
    assert_eq!(status, StatusCode::OK, "{replayed_b}");
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 2);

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

    // Creating a second engagement with initial reviewerMemberId records 0 events while draft,
    // then 1 invite event when released (and 0 on replayed creation or replayed release).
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
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        3,
        "creating a draft engagement with reviewerMemberId must record 0 events before release"
    );
    // Replaying engagement creation records no event.
    let (status, _) = call(&app, ENGAGEMENTS, &operator, Some(eng2_body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 3);

    release(&app, &operator, &eng2).await;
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
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng2_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outbox_rows(&pool, &workspace).await.len(), 4);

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

    // 8. Refused actions (including withdrawn-record 403s) record NO notification events.
    // Open a follow-up on chk-eng-w before withdrawing it so we can verify withdrawn-record 403s
    // on open, response, and resolution all emit 0 notification events.
    let (status, withdrawn_fu) = call(
        &app,
        &feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "fu-withdrawn-open",
            "action": "follow_up",
            "selection": withdrawn_sel,
            "prompt": "Check log retention period.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{withdrawn_fu}");
    let withdrawn_fu_id = withdrawn_fu["id"].as_str().unwrap().to_owned();

    withdraw_check(
        &app,
        &operator,
        &workspace,
        &eng1_id,
        "chk-eng-w",
        &withdrawn_digest,
        "withdraw-chk-eng-w",
    )
    .await;

    let count_before_refusals = outbox_rows(&pool, &workspace).await.len();

    // Withdrawn engagement record refuses reviewer open, operator response, and reviewer
    // resolution with 403 audit_record_withdrawn and writes 0 outbox rows.
    let (status, body) = call(
        &app,
        &feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "withdrawn-open-refused",
            "action": "follow_up",
            "selection": withdrawn_sel,
            "prompt": "Should be refused because check is withdrawn.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "audit_record_withdrawn");

    let (status, body) = call(
        &app,
        &feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "withdrawn-reply-refused",
            "action": "response",
            "followUpId": withdrawn_fu_id,
            "note": "Should be refused because check is withdrawn.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "audit_record_withdrawn");

    let (status, body) = call(
        &app,
        &feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "withdrawn-resolve-refused",
            "action": "resolution",
            "followUpId": withdrawn_fu_id,
            "note": "Should be refused because check is withdrawn.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "audit_record_withdrawn");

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
    assert!(
        outbox_rows(&pool, &workspace).await.is_empty(),
        "draft engagement creation must record 0 invite events before release"
    );
    release(&app, &operator, &eng).await;

    // Initial invite event emitted on release for reviewerMemberId.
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

    // --- Part D: Multi-engagement check-level reply scoping (`engagements.len() > 1`) ---
    let _co_auditor_1 = sign_in(
        &app,
        &pool,
        &workspace,
        "co-auditor-1",
        Role::Reviewer,
        None,
    )
    .await;
    let _co_auditor_2 = sign_in(
        &app,
        &pool,
        &workspace,
        "co-auditor-2",
        Role::Reviewer,
        None,
    )
    .await;
    let _removed_auditor = sign_in(
        &app,
        &pool,
        &workspace,
        "removed-auditor",
        Role::Reviewer,
        None,
    )
    .await;
    let _third_auditor = sign_in(
        &app,
        &pool,
        &workspace,
        "third-auditor",
        Role::Reviewer,
        None,
    )
    .await;

    seed_check(&pool, &workspace, "chk-multi", "Multi-engagement check").await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-multi").await;
    let multi_sel = check_selection(&app, &operator, "chk-multi").await;
    let multi_digest = multi_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // eng_m1: auditor-eng + co-auditor-1 + removed-auditor (later removed).
    let (status, eng_m1) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-m1-create",
            "title": "Multi Engagement 1",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [multi_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_m1}");
    let eng_m1_id = eng_m1["id"].as_str().unwrap().to_owned();
    for (req_id, member_id) in [
        ("eng-m1-inv-co1", "co-auditor-1"),
        ("eng-m1-inv-rem", "removed-auditor"),
    ] {
        let (status, body) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_m1_id}/reviewers"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "manager",
                "requestId": req_id,
                "person": { "kind": "member", "memberId": member_id },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    release(&app, &operator, &eng_m1).await;
    let (status, body) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_m1_id}/reviewers/removed-auditor/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // eng_m2: auditor-eng + co-auditor-2.
    let (status, eng_m2) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-m2-create",
            "title": "Multi Engagement 2",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [multi_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_m2}");
    let eng_m2_id = eng_m2["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_m2_id}/reviewers"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-m2-inv-co2",
            "person": { "kind": "member", "memberId": "co-auditor-2" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    release(&app, &operator, &eng_m2).await;

    // eng_m3: third-auditor ONLY (does not include auditor-eng).
    let (status, eng_m3) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-m3-create",
            "title": "Multi Engagement 3",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "third-auditor",
            "selections": [multi_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_m3}");
    release(&app, &operator, &eng_m3).await;

    let multi_open_path = "/api/checks/chk-multi/review/follow-ups";
    let (status, m_opened) = call(
        &app,
        multi_open_path,
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": multi_digest,
            "requestId": "m-open-1",
            "prompt": "Confirm shared check scope across engagements.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{m_opened}");
    let m_fu_id = m_opened["followUps"][0]["id"].as_str().unwrap().to_owned();

    let count_before_multi_reply = outbox_rows(&pool, &workspace).await.len();
    let (status, m_resp) = call(
        &app,
        &format!("{multi_open_path}/{m_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": multi_digest,
            "requestId": "m-resp-1",
            "note": "Confirmed across both active engagements.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{m_resp}");

    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), count_before_multi_reply + 1);
    let multi_reply = rows.last().unwrap();
    assert_eq!(
        multi_reply.event_kind,
        NotificationEventKind::AuditorReply.as_str()
    );
    assert_eq!(
        multi_reply.recipient_scope.0,
        RecipientScope::members(["auditor-eng", "co-auditor-1", "co-auditor-2"]),
        "multi-engagement check reply must include only active reviewers of matching engagements"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_level_reply_skips_withdrawn_and_expired_checks_despite_review_grants() {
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

    // 1. Withdrawn check with intact review_grants -> 0 auditor_reply events.
    seed_check(&pool, &workspace, "chk-withdrawn", "Secret branch settings").await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-withdrawn").await;
    let w_sel = check_selection(&app, &operator, "chk-withdrawn").await;
    let w_digest = w_sel["evidenceRevisionDigest"].as_str().unwrap().to_owned();
    let (status, eng_w) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-w-create",
            "title": "Withdrawn Check Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [w_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_w}");
    let eng_w_id = eng_w["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_w).await;

    let (status, w_opened) = call(
        &app,
        "/api/checks/chk-withdrawn/review/follow-ups",
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": w_digest,
            "requestId": "w-open-1",
            "prompt": "Provide branch protection rule history.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{w_opened}");
    let w_fu_id = w_opened["followUps"][0]["id"].as_str().unwrap().to_owned();

    withdraw_check(
        &app,
        &operator,
        &workspace,
        &eng_w_id,
        "chk-withdrawn",
        &w_digest,
        "withdraw-chk-w",
    )
    .await;
    // Verify review_grants still exists and reviewer_guard refuses direct check review.
    let grant_still_present: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM review_grants
             WHERE workspace_id = $1 AND member_id = $2 AND check_id = $3
         )",
    )
    .bind(&workspace)
    .bind("auditor-eng")
    .bind("chk-withdrawn")
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(grant_still_present);
    let (status, body) = call(&app, "/api/checks/chk-withdrawn/review", &auditor_eng, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "audit_record_withdrawn");

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, resp) = call(
        &app,
        &format!("/api/checks/chk-withdrawn/review/follow-ups/{w_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": w_digest,
            "requestId": "w-resp-1",
            "note": "Operator note after check withdrawal.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "check-level reply after withdrawal must emit 0 events even when review_grants remains"
    );

    // 2. Expired engagement access window with intact review_grants -> 0 auditor_reply events.
    seed_check(&pool, &workspace, "chk-expired", "Expired window check").await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-expired").await;
    let exp_sel = check_selection(&app, &operator, "chk-expired").await;
    let exp_digest = exp_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, eng_exp) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-exp-create",
            "title": "Expired Window Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [exp_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_exp}");
    let eng_exp_id = eng_exp["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_exp).await;

    let (status, exp_opened) = call(
        &app,
        "/api/checks/chk-expired/review/follow-ups",
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": exp_digest,
            "requestId": "exp-open-1",
            "prompt": "Confirm window access check.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exp_opened}");
    let exp_fu_id = exp_opened["followUps"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    expire_engagement_window(&pool, &workspace, &eng_exp_id).await;
    let (status, _) = call(&app, "/api/checks/chk-expired/review", &auditor_eng, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, resp) = call(
        &app,
        &format!("/api/checks/chk-expired/review/follow-ups/{exp_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": exp_digest,
            "requestId": "exp-resp-1",
            "note": "Operator note after access window expiry.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "check-level reply after engagement access window expiry must emit 0 events"
    );

    // 3. Cross-revision withdrawal: digest_v1 withdrawn in engagement while follow-up is on
    //    digest_v2 -> reviewer_guard refuses with 403, so operator reply must emit 0 events.
    seed_check(&pool, &workspace, "chk-xrev", "Cross-revision check").await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-xrev").await;
    let v1_sel = check_selection(&app, &operator, "chk-xrev").await;
    let v1_digest = v1_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, eng_xrev) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-xrev-create",
            "title": "Cross-Revision Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [v1_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_xrev}");
    let eng_xrev_id = eng_xrev["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_xrev).await;

    // Advance chk-xrev to a second revision digest_v2.
    sqlx::query(
        "UPDATE checks SET checked_at = '2026-01-20T12:00:00Z' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind("chk-xrev")
    .execute(&pool)
    .await
    .unwrap();
    let v2_sel = check_selection(&app, &operator, "chk-xrev").await;
    let v2_digest = v2_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(v1_digest, v2_digest);

    let (status, xrev_opened) = call(
        &app,
        "/api/checks/chk-xrev/review/follow-ups",
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": v2_digest,
            "requestId": "xrev-open-1",
            "prompt": "Question on v2 revision.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{xrev_opened}");
    let xrev_fu_id = xrev_opened["followUps"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    withdraw_check(
        &app,
        &operator,
        &workspace,
        &eng_xrev_id,
        "chk-xrev",
        &v1_digest,
        "withdraw-chk-xrev-v1",
    )
    .await;
    let (status, body) = call(&app, "/api/checks/chk-xrev/review", &auditor_eng, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "audit_record_withdrawn");

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, resp) = call(
        &app,
        &format!("/api/checks/chk-xrev/review/follow-ups/{xrev_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": v2_digest,
            "requestId": "xrev-resp-1",
            "note": "Operator note after v1 withdrawal.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "cross-revision withdrawal must block check-level reply events"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_level_reply_skips_restricted_and_redacted_checks() {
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
    let _restricted_only = sign_in(
        &app,
        &pool,
        &workspace,
        "restricted-only",
        Role::Reviewer,
        None,
    )
    .await;
    let _open_co = sign_in(&app, &pool, &workspace, "open-co", Role::Reviewer, None).await;

    // 1. Export restriction `check_receipts` via PUT /export-restrictions -> 0 events, no raw title.
    seed_check(
        &pool,
        &workspace,
        "chk-restricted",
        "Sensitive tenant prod-db check",
    )
    .await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-restricted").await;
    let res_sel = check_selection(&app, &operator, "chk-restricted").await;
    let res_digest = res_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, eng_res) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-res-create",
            "title": "Restricted Export Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [res_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_res}");
    let eng_res_id = eng_res["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_res).await;

    let (status, res_opened) = call(
        &app,
        "/api/checks/chk-restricted/review/follow-ups",
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": res_digest,
            "requestId": "res-open-1",
            "prompt": "Confirm prod-db encryption settings.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{res_opened}");
    let res_fu_id = res_opened["followUps"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    set_export_restrictions(
        &app,
        &operator,
        &workspace,
        &eng_res_id,
        &["check_receipts"],
    )
    .await;
    let (status, body) = call(
        &app,
        "/api/checks/chk-restricted/review",
        &auditor_eng,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "unredacted_export_restricted");

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, resp) = call(
        &app,
        &format!("/api/checks/chk-restricted/review/follow-ups/{res_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": res_digest,
            "requestId": "res-resp-1",
            "note": "Operator response while check_receipts is export-restricted.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "export-restricted check_receipts must emit 0 check-level reply events"
    );

    // 2. Per-pin redaction (`c.redaction_id IS NOT NULL`) with empty restricted_export_classes ->
    //    reviewer_guard returns 403 unredacted_export_restricted, so reply emits 0 events.
    seed_check(
        &pool,
        &workspace,
        "chk-redacted",
        "Sensitive customer VPC title",
    )
    .await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-redacted").await;
    let red_sel = check_selection(&app, &operator, "chk-redacted").await;
    let red_digest = red_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, eng_red) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-red-create",
            "title": "Per-Pin Redacted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [red_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_red}");
    let eng_red_id = eng_red["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_red).await;

    let (status, red_opened) = call(
        &app,
        "/api/checks/chk-redacted/review/follow-ups",
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": red_digest,
            "requestId": "red-open-1",
            "prompt": "Review VPC check details.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{red_opened}");
    let red_fu_id = red_opened["followUps"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, redaction) = call(
        &app,
        &format!("/api/checks/chk-redacted/revisions/{red_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "red-create-1",
            "redactedFields": ["title", "description"],
            "reason": "Mask customer VPC name",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{redaction}");
    let redaction_id: i64 = redaction["redaction"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE audit_engagement_checks
         SET redaction_id = $4
         WHERE workspace_id = $1 AND engagement_id = $2 AND check_id = $3",
    )
    .bind(&workspace)
    .bind(&eng_red_id)
    .bind("chk-redacted")
    .bind(redaction_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, "/api/checks/chk-redacted/review", &auditor_eng, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "unredacted_export_restricted");

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, resp) = call(
        &app,
        &format!("/api/checks/chk-redacted/review/follow-ups/{red_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": red_digest,
            "requestId": "red-resp-1",
            "note": "Operator response while pin has a redaction_id.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "per-pin redacted check must emit 0 direct check-level reply events"
    );

    // 3. Dual engagement: restricted eng_dual_res + open unrestricted eng_dual_open ->
    //    reply must target ONLY eng_dual_open, never leaking to eng_dual_res's reviewers.
    seed_check(&pool, &workspace, "chk-dual", "Dual engagement check").await;
    grant_check(&pool, &workspace, "auditor-eng", "chk-dual").await;
    let dual_sel = check_selection(&app, &operator, "chk-dual").await;
    let dual_digest = dual_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, eng_dual_res) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-dual-res-create",
            "title": "Dual Restricted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "restrictedExportClasses": ["check_receipts"],
            "selections": [dual_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_dual_res}");
    let eng_dual_res_id = eng_dual_res["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_dual_res_id}/reviewers"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-dual-res-inv",
            "person": { "kind": "member", "memberId": "restricted-only" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    release(&app, &operator, &eng_dual_res).await;

    let (status, eng_dual_open) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-dual-open-create",
            "title": "Dual Unrestricted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-eng",
            "selections": [dual_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_dual_open}");
    let eng_dual_open_id = eng_dual_open["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_dual_open_id}/reviewers"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-dual-open-inv",
            "person": { "kind": "member", "memberId": "open-co" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    release(&app, &operator, &eng_dual_open).await;

    let (status, dual_opened) = call(
        &app,
        "/api/checks/chk-dual/review/follow-ups",
        &auditor_eng,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-eng",
            "evidenceRevisionDigest": dual_digest,
            "requestId": "dual-open-1",
            "prompt": "Check details via unrestricted engagement.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dual_opened}");
    let dual_fu_id = dual_opened["followUps"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, resp) = call(
        &app,
        &format!("/api/checks/chk-dual/review/follow-ups/{dual_fu_id}/responses"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "evidenceRevisionDigest": dual_digest,
            "requestId": "dual-resp-1",
            "note": "Shared only with the unrestricted engagement.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(rows.len(), count_before + 1);
    let reply = rows.last().unwrap();
    assert_eq!(
        reply.event_kind,
        NotificationEventKind::AuditorReply.as_str()
    );
    assert_eq!(
        reply.recipient_scope.0,
        RecipientScope::engagement_reviewers(&eng_dual_open_id),
        "restricted engagement must be excluded from reply recipients"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_reply_skips_access_ended_and_reviewer_removed() {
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
    seed_check(&pool, &workspace, "chk-state", "Access state check").await;
    let sel = check_selection(&app, &operator, "chk-state").await;

    // Create both engagements up front so auditor-a still has an active session via eng_rr when
    // eng_ae's access window expires (verifying eng_ae returns 404 rather than ending the session).
    let (status, eng_ae) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-ae-create",
            "title": "Access Ended Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-a",
            "selections": [sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_ae}");
    let eng_ae_id = eng_ae["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_ae).await;

    let (status, eng_rr) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "eng-rr-create",
            "title": "Reviewer Removed Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-a",
            "selections": [sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_rr}");
    let eng_rr_id = eng_rr["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &eng_rr).await;

    // 1. Expired access window (`access_ended`) -> operator reply succeeds with 201 and 0 events.
    let ae_feedback_path = format!("{ENGAGEMENTS}/{eng_ae_id}/feedback");
    let (status, ae_opened) = call(
        &app,
        &ae_feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "ae-open-1",
            "action": "follow_up",
            "selection": sel,
            "prompt": "Question before window ends.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ae_opened}");
    let ae_fu_id = ae_opened["id"].as_str().unwrap().to_owned();

    expire_engagement_window(&pool, &workspace, &eng_ae_id).await;
    let (status, ae_detail) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_ae_id}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ae_detail}");
    assert_eq!(ae_detail["engagement"]["state"], "access_ended");
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_ae_id}"),
        &auditor_a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, ae_reply) = call(
        &app,
        &ae_feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "ae-reply-1",
            "action": "response",
            "followUpId": ae_fu_id,
            "note": "Reply recorded after access window ended.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ae_reply}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "engagement reply on access_ended engagement must emit 0 events"
    );

    // 2. All reviewers removed (`reviewer_removed`) -> operator reply returns 201 and 0 events.
    let rr_feedback_path = format!("{ENGAGEMENTS}/{eng_rr_id}/feedback");
    let (status, rr_opened) = call(
        &app,
        &rr_feedback_path,
        &auditor_a,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-a",
            "requestId": "rr-open-1",
            "action": "follow_up",
            "selection": sel,
            "prompt": "Question before reviewer is removed.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rr_opened}");
    let rr_fu_id = rr_opened["id"].as_str().unwrap().to_owned();

    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_rr_id}/reviewers/auditor-a/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, rr_detail) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_rr_id}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{rr_detail}");
    assert_eq!(rr_detail["engagement"]["state"], "reviewer_removed");
    assert_eq!(rr_detail["engagement"]["activeReviewers"], 0);

    let count_before = outbox_rows(&pool, &workspace).await.len();
    let (status, rr_reply) = call(
        &app,
        &rr_feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "rr-reply-1",
            "action": "response",
            "followUpId": rr_fu_id,
            "note": "Reply recorded after all reviewers were removed.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rr_reply}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        count_before,
        "engagement reply on reviewer_removed engagement must emit 0 events"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn draft_engagement_invites_emit_on_release_and_dedupe_on_replay() {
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
    let _auditor_a = sign_in(&app, &pool, &workspace, "auditor-a", Role::Reviewer, None).await;
    let _auditor_b = sign_in(&app, &pool, &workspace, "auditor-b", Role::Reviewer, None).await;
    seed_check(&pool, &workspace, "chk-draft", "Draft invite check").await;
    let sel = check_selection(&app, &operator, "chk-draft").await;

    // 1. Draft create with initial reviewerMemberId -> 0 events.
    let (status, eng) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "draft-eng-create",
            "title": "Draft Deferred Invite Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-a",
            "selections": [sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    assert!(
        outbox_rows(&pool, &workspace).await.is_empty(),
        "draft create with reviewerMemberId must record 0 events"
    );

    // 2. Adding existing auditor-b and new auditor-c while still draft -> 0 events.
    let invite_path = format!("{ENGAGEMENTS}/{eng_id}/reviewers");
    let (status, body) = call(
        &app,
        &invite_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "draft-inv-b",
            "person": { "kind": "member", "memberId": "auditor-b" },
            "lead": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(
        &app,
        &invite_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "draft-inv-c",
            "person": {
                "kind": "new",
                "newMemberId": "auditor-c",
                "displayName": "Removed Before Release",
                "contactEmail": "removed@audit.example",
            },
            "lead": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Remove auditor-c before release so only auditor-a and auditor-b are active at release.
    let (status, body) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/reviewers/auditor-c/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        outbox_rows(&pool, &workspace).await.is_empty(),
        "all draft team changes before release must record 0 events"
    );

    // 3. Releasing emits 1 invite per active reviewer (auditor-a, auditor-b).
    release(&app, &operator, &eng).await;
    let rows = outbox_rows(&pool, &workspace).await;
    assert_eq!(
        rows.len(),
        2,
        "releasing must record 1 engagement_access event per active reviewer"
    );
    let expected_link = format!("/audits/engagements?engagement={eng_id}");
    for (row, expected_member, expected_lead) in [
        (&rows[0], "auditor-a", true),
        (&rows[1], "auditor-b", false),
    ] {
        assert_eq!(
            row.event_kind,
            NotificationEventKind::EngagementAccess.as_str()
        );
        assert_eq!(
            row.category,
            NotificationCategory::EngagementAccess.as_str()
        );
        assert_eq!(row.actor_member_id.as_deref(), Some("manager"));
        assert_eq!(row.target_kind, "audit_engagement");
        assert_eq!(row.target_id, eng_id);
        assert_eq!(row.target_title, "Draft Deferred Invite Audit");
        assert_eq!(row.link_path, expected_link);
        assert_eq!(
            row.recipient_scope.0,
            RecipientScope::members([expected_member])
        );
        assert!(
            row.dedupe_key.starts_with(&format!(
                "audit_reviewer_invited:{eng_id}:{expected_member}:"
            )),
            "unexpected dedupe key: {}",
            row.dedupe_key
        );
        assert_eq!(row.payload.0["engagementId"], eng_id);
        assert_eq!(
            row.payload.0["engagementTitle"],
            "Draft Deferred Invite Audit"
        );
        assert_eq!(row.payload.0["reviewerMemberId"], expected_member);
        assert_eq!(row.payload.0["lead"], expected_lead);
    }

    // 4. Replaying release emits 0 duplicates.
    let (status, body) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "manager" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        outbox_rows(&pool, &workspace).await.len(),
        2,
        "replayed release must record 0 duplicate invite events"
    );
}
