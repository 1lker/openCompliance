use std::borrow::Cow;

use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;

const POLICIES: &str = "/api/program/policies";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn router(pool: &PgPool) -> Router {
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

async fn utc_day(pool: &PgPool, offset: i32) -> String {
    sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + $1)::text")
        .bind(offset)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_reassign_policy_owners_updates_active_skips_unchanged_and_retired_and_enforces_access()
 {
    use crate::capabilities::Preset;

    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let target = sign_in(&pool, &app, &workspace, "target", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("approver")
    .bind(&[Preset::Approver][..])
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "foreign", Role::Operator).await;

    let create_policy = |member: &str, cookie: &str, ws: &str, req: &str, title: &str| {
        let app = app.clone();
        let cookie = cookie.to_owned();
        let body = json!({
            "workspaceId": ws,
            "memberId": member,
            "requestId": req,
            "title": title,
            "content": "Policy content.",
        });
        async move {
            let (status, created) = call(&app, POLICIES, Some(&cookie), Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["revision"]["policyId"].as_str().unwrap().to_owned()
        }
    };

    let active_one = create_policy("manager", &manager, &workspace, "pol-1", "Policy One").await;
    let active_two = create_policy("manager", &manager, &workspace, "pol-2", "Policy Two").await;
    let already_target =
        create_policy("target", &target, &workspace, "pol-3", "Policy Three").await;
    let retired_id =
        create_policy("manager", &manager, &workspace, "pol-4", "Retired Policy").await;
    let foreign_id = create_policy(
        "foreign",
        &foreign,
        &other_workspace,
        "pol-f",
        "Foreign Policy",
    )
    .await;

    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{retired_id}/retire"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "retire-pol-4",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    const REASSIGN: &str = "/api/program/policies/reassign-owner";

    // Approver (can read policies, lacks program_management) and Reviewer are refused with 403.
    for (member, cookie) in [("approver", &approver), ("reviewer", &reviewer)] {
        let (status, body) = call(
            &app,
            REASSIGN,
            Some(cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": member,
                "requestId": "pol-owner-refused",
                "policyIds": [&active_one],
                "ownerMemberId": "target",
            })),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
        );
    }

    // Foreign workspace policy returns byte-identical 404 as missing policy and changes nothing.
    let foreign_answer = call(
        &app,
        REASSIGN,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "pol-owner-foreign",
            "policyIds": [&active_one, &foreign_id],
            "ownerMemberId": "target",
        })),
    )
    .await;
    let missing_answer = call(
        &app,
        REASSIGN,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "pol-owner-missing",
            "policyIds": [&active_one, "999999999"],
            "ownerMemberId": "target",
        })),
    )
    .await;
    assert_eq!(
        foreign_answer,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(foreign_answer, missing_answer);

    // Non-operator target owner is refused with 404.
    let (status, _) = call(
        &app,
        REASSIGN,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "pol-owner-reviewer",
            "policyIds": [&active_one],
            "ownerMemberId": "reviewer",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Valid bulk reassignment updates active policies and skips unchanged and retired.
    let batch = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "pol-owner-1",
        "policyIds": [&active_one, &active_two, &already_target, &retired_id],
        "ownerMemberId": "target",
    });
    let (status, outcome) = call(&app, REASSIGN, Some(&manager), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(
        outcome["updated"],
        json!([{"id": active_one}, {"id": active_two}])
    );
    assert_eq!(
        outcome["skipped"],
        json!([
            {"id": already_target, "reason": "unchanged"},
            {"id": retired_id, "reason": "retired"},
        ])
    );

    // Confirm persisted owners.
    for id in [&active_one, &active_two, &already_target] {
        let (status, detail) = call(&app, &format!("{POLICIES}/{id}"), Some(&manager), None).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["policy"]["ownerMemberId"], "target");
    }
    let (status, retired_detail) = call(
        &app,
        &format!("{POLICIES}/{retired_id}"),
        Some(&manager),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retired_detail}");
    assert_eq!(retired_detail["policy"]["ownerMemberId"], "manager");

    // Each policy the batch moved has its own Activity entry, by the manager, naming the policy.
    let (status, activity) = call(&app, "/api/workspace/activity", Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let mut changed: Vec<(String, String, String)> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "policy_owner_changed")
        .map(|event| {
            (
                event["policyId"].as_str().unwrap().to_owned(),
                event["policyTitle"].as_str().unwrap().to_owned(),
                event["memberId"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    changed.sort();
    let mut expected = vec![
        (
            active_one.clone(),
            "Policy One".to_owned(),
            "manager".to_owned(),
        ),
        (
            active_two.clone(),
            "Policy Two".to_owned(),
            "manager".to_owned(),
        ),
    ];
    expected.sort();
    assert_eq!(changed, expected);

    // An exact retry answers what the first attempt did and records nothing more.
    let (status, replayed) = call(&app, REASSIGN, Some(&manager), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["updated"], outcome["updated"]);
    assert_eq!(replayed["skipped"], outcome["skipped"]);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'policy_owner_changed'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);

    // The same request ID for a different batch is refused.
    let mut reused = batch;
    reused["ownerMemberId"] = json!("manager");
    let (status, refused) = call(&app, REASSIGN, Some(&manager), Some(reused)).await;
    assert_eq!(
        (status, refused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn in_place_draft_edits_preserve_author_enforce_independence_and_keep_append_only_rows() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;
    let carol = sign_in(&pool, &app, &workspace, "carol", Role::Operator).await;

    let create_rev1 = json!({
        "workspaceId": workspace,
        "memberId": "alice",
        "requestId": "edit-586-1-create",
        "title": "Change control policy",
        "content": "Initial draft by Alice."
    });
    let (status, created) = call(&app, POLICIES, Some(&alice), Some(create_rev1.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let id_num = id.parse::<i64>().unwrap();
    let policy_path = format!("{POLICIES}/{id}");
    let revisions_path = format!("{policy_path}/revisions");

    // Bob edits Alice's draft in place (edit 1): Alice stays createdByMemberId, Bob is recorded as editor.
    let edit_1 = json!({
        "workspaceId": workspace,
        "memberId": "bob",
        "requestId": "bob-edit-1",
        "expectedRevision": 1,
        "title": "Change control policy",
        "content": "Edited V1 by Bob.",
        "inPlace": true
    });
    let (status, edited_1) = call(&app, &revisions_path, Some(&bob), Some(edit_1.clone())).await;
    assert_eq!(status, StatusCode::OK, "{edited_1}");
    assert_eq!(edited_1["revision"]["createdByMemberId"], "alice");
    assert_eq!(edited_1["revision"]["editedByMemberIds"], json!(["bob"]));
    assert_eq!(edited_1["revision"]["content"], "Edited V1 by Bob.");

    // Exact replay of edit 1 is idempotent.
    let (status, replay_1) = call(&app, &revisions_path, Some(&bob), Some(edit_1.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replay_1}");
    assert_eq!(replay_1["revision"]["content"], "Edited V1 by Bob.");

    // Bob makes a second in-place edit (edit 2): both append-only rows are kept. It must say what it read.
    let mut edit_2 = json!({
        "workspaceId": workspace,
        "memberId": "bob",
        "requestId": "bob-edit-2",
        "expectedRevision": 1,
        "title": "Change control policy",
        "content": "Edited V2 by Bob.",
        "inPlace": true
    });
    let (status, unread) = call(&app, &revisions_path, Some(&bob), Some(edit_2.clone())).await;
    assert_eq!(
        (status, unread),
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "expected_draft_edits_required"})
        )
    );
    edit_2["expectedDraftEdits"] = json!(1);
    let (status, edited_2) = call(&app, &revisions_path, Some(&bob), Some(edit_2.clone())).await;
    assert_eq!(status, StatusCode::OK, "{edited_2}");
    assert_eq!(edited_2["revision"]["createdByMemberId"], "alice");
    assert_eq!(edited_2["revision"]["content"], "Edited V2 by Bob.");

    // Alice still has the text of edit 1 open: her save must not replace edit 2, which she never saw.
    let (status, overwrite) = call(
        &app,
        &revisions_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "alice-outdated-edit",
            "expectedRevision": 1,
            "title": "Change control policy",
            "content": "Written over edit 1.",
            "inPlace": true,
            "startedFrom": { "title": "Change control policy", "content": "Edited V1 by Bob." }
        })),
    )
    .await;
    assert_eq!(
        (status, overwrite),
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    // The count alone refuses it too, also when only the change class was saved in between.
    let (status, outdated_count) = call(
        &app,
        &revisions_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "alice-outdated-count",
            "expectedRevision": 1,
            "title": "Change control policy",
            "content": "Written over edit 2.",
            "inPlace": true,
            "expectedDraftEdits": 1
        })),
    )
    .await;
    assert_eq!(
        (status, outdated_count),
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    let edit_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_policy_draft_edits
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&workspace)
    .bind(id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(edit_rows, 2);

    // Delayed replay of edit 1 returns 200 without clobbering V2; reusing edit 1 with a different body returns 409.
    let (status, delayed_replay_1) = call(&app, &revisions_path, Some(&bob), Some(edit_1)).await;
    assert_eq!(status, StatusCode::OK, "{delayed_replay_1}");
    assert_eq!(delayed_replay_1["revision"]["content"], "Edited V2 by Bob.");

    let (status, reused_1) = call(
        &app,
        &revisions_path,
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "bob-edit-1",
            "expectedRevision": 1,
            "title": "Change control policy",
            "content": "Different body on old request ID.",
            "inPlace": true
        })),
    )
    .await;
    assert_eq!(
        (status, reused_1),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // After revision 1 in-place edits, an exact replay of Alice's original create request still
    // returns 200, while a different body under the same request ID (even matching the edited
    // revision 1 text) returns 409 request_id_reused.
    let (status, create_replay) = call(&app, POLICIES, Some(&alice), Some(create_rev1)).await;
    assert_eq!(status, StatusCode::OK, "{create_replay}");
    assert_eq!(create_replay["revision"]["policyId"], id);
    assert_eq!(create_replay["revision"]["revision"], 1);
    assert_eq!(create_replay["revision"]["createdByMemberId"], "alice");
    assert_eq!(create_replay["revision"]["content"], "Edited V2 by Bob.");

    let (status, create_conflict) = call(
        &app,
        POLICIES,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "edit-586-1-create",
            "title": "Change control policy",
            "content": "Edited V2 by Bob."
        })),
    )
    .await;
    assert_eq!(
        (status, create_conflict),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Alice (original author) is still refused as self-approval even after Bob edited her draft.
    let today = open_compliance_core::test_support::utc_today(&pool)
        .await
        .to_string();
    let (status, alice_self) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "alice-approve-1",
            "expectedDraftEdits": 2,
            "decision": "approved",
            "reason": "Looks good.",
            "singleOperator": false,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(
        (status, alice_self),
        (
            StatusCode::FORBIDDEN,
            json!({"error": "independent_approver_required"})
        )
    );

    // Bob (in-place editor) is also refused independent approval.
    let (status, bob_self) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "bob-approve-1",
            "expectedDraftEdits": 2,
            "decision": "approved",
            "reason": "Looks good.",
            "singleOperator": false,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(
        (status, bob_self),
        (
            StatusCode::FORBIDDEN,
            json!({"error": "independent_approver_required"})
        )
    );

    // Carol (neither author nor editor) cannot pass singleOperator: true, and succeeds with singleOperator: false.
    let (status, _) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&carol),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "carol",
            "requestId": "carol-misused",
            "expectedDraftEdits": 2,
            "decision": "approved",
            "reason": "Looks good.",
            "singleOperator": true,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // An approval that names no text, or the text before Bob's second edit, is refused although the revision matches.
    for (read, expected, code) in [
        (
            Value::Null,
            StatusCode::BAD_REQUEST,
            "expected_draft_edits_required",
        ),
        (json!(1), StatusCode::CONFLICT, "revision_changed"),
    ] {
        // Sending that text for review is refused the same way.
        let (status, refused) = call(
            &app,
            &format!("{revisions_path}/1/submit"),
            Some(&alice),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "alice",
                "requestId": "alice-stale-submit",
                "expectedDraftEdits": read
            })),
        )
        .await;
        assert_eq!((status, refused), (expected, json!({"error": code})));
        let (status, refused) = call(
            &app,
            &format!("{revisions_path}/1/review"),
            Some(&carol),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "carol",
                "requestId": "carol-stale",
                "expectedDraftEdits": read,
                "decision": "approved",
                "reason": "Independent approval.",
                "singleOperator": false,
                "effectiveFrom": today
            })),
        )
        .await;
        assert_eq!((status, refused), (expected, json!({"error": code})));
    }

    let (status, carol_ok) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&carol),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "carol",
            "requestId": "carol-approve-1",
            "expectedDraftEdits": 2,
            "decision": "approved",
            "reason": "Independent approval.",
            "singleOperator": false,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{carol_ok}");
    assert_eq!(carol_ok["revision"]["review"]["singleOperator"], false);

    // Alice creates rev 2, Bob edits rev 2 in place, Alice's creation retry still replays 200 and Bob can approve with singleOperator: true.
    let rev2_create = json!({
        "workspaceId": workspace,
        "memberId": "alice",
        "requestId": "rev2-create",
        "expectedRevision": 1,
        "title": "Change control policy",
        "content": "Rev 2 initial by Alice.",
        "changeClass": "material"
    });
    let (status, rev2) = call(
        &app,
        &revisions_path,
        Some(&alice),
        Some(rev2_create.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev2}");
    let (status, rev2_edited) = call(
        &app,
        &revisions_path,
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "rev2-bob-edit",
            "expectedRevision": 2,
            "title": "Change control policy",
            "content": "Rev 2 edited in place by Bob.",
            "inPlace": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev2_edited}");
    assert_eq!(rev2_edited["revision"]["createdByMemberId"], "alice");

    let (status, rev2_replay) = call(&app, &revisions_path, Some(&alice), Some(rev2_create)).await;
    assert_eq!(status, StatusCode::OK, "{rev2_replay}");
    assert_eq!(rev2_replay["revision"]["revision"], 2);

    let (status, rev2_conflict) = call(
        &app,
        &revisions_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "rev2-create",
            "expectedRevision": 1,
            "title": "Change control policy",
            "content": "Mismatched body.",
            "changeClass": "material"
        })),
    )
    .await;
    assert_eq!(
        (status, rev2_conflict),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Saving only the text in the second language counts as well: the draft Alice read before it is not sent for review.
    let (status, second_saved) = call(
        &app,
        &revisions_path,
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "rev2-bob-second-text",
            "expectedRevision": 2,
            "title": "Change control policy",
            "content": "Rev 2 edited in place by Bob.",
            "secondText": {
                "firstLanguage": "en",
                "language": "tr",
                "title": "Değişiklik politikası",
                "content": "Bob'un düzenlediği metin.",
                "prevailingLanguage": "en"
            },
            "inPlace": true,
            "expectedDraftEdits": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second_saved}");
    assert_eq!(second_saved["revision"]["draftEdits"], 2);
    let (status, refused) = call(
        &app,
        &format!("{revisions_path}/2/submit"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "alice-stale-submit-2",
            "expectedDraftEdits": 1
        })),
    )
    .await;
    assert_eq!(
        (status, refused),
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    let (status, bob_single) = call(
        &app,
        &format!("{revisions_path}/2/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "bob-single-op-2",
            "expectedDraftEdits": 2,
            "decision": "approved",
            "reason": "Single-operator approval after editing.",
            "singleOperator": true,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bob_single}");
    assert_eq!(bob_single["revision"]["review"]["singleOperator"], true);

    exceptions_need_an_independent_approver_and_end_by_themselves(
        &pool,
        &app,
        &workspace,
        &id,
        [&alice, &bob, &carol],
    )
    .await;
}

/// An exception to the policy `id`, which is in force: nobody approves their own while another approver is
/// left, another workspace's reads like a missing one, and one past its last day is over by itself.
async fn exceptions_need_an_independent_approver_and_end_by_themselves(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    id: &str,
    [alice, bob, carol]: [&str; 3],
) {
    let path = format!("{POLICIES}/{id}/exceptions");
    let body = |member: &str, request: &str, fields: Value| {
        let mut body = json!({"workspaceId": workspace, "memberId": member, "requestId": request});
        body.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        Some(body)
    };
    let person: String = sqlx::query_scalar(
        "INSERT INTO policy_directory_people (workspace_id, member_id, display_name)
         VALUES ($1, 'bob', 'Bob') RETURNING id::text",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    let last_day = utc_day(pool, 20).await;
    let proposal = json!({"personId": person, "reason": "Works offline.", "expiresOn": last_day});
    let (status, proposed) = call(
        app,
        &path,
        Some(alice),
        body("alice", "exempt-1", proposal.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exception = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let decision = format!("{path}/{exception}/decision");
    let approval = |single: bool| json!({"decision": "approved", "reason": "Agreed.", "singleOperator": single});

    // Neither the proposer nor the exempt person decides, also not with the mark, while Carol can.
    for (member, cookie) in [("alice", alice), ("bob", bob)] {
        for single in [false, true] {
            let refused = call(
                app,
                &decision,
                Some(cookie),
                body(member, "own-1", approval(single)),
            )
            .await;
            assert_eq!(
                refused,
                (
                    StatusCode::FORBIDDEN,
                    json!({"error": "independent_approver_required"})
                )
            );
        }
    }

    // Another workspace's exception and policy answer like missing ones.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(pool, app, &foreign_workspace, "foreign", Role::Operator).await;
    for (target, payload) in [
        (path.clone(), None),
        (path.clone(), Some(proposal.clone())),
        (decision.clone(), Some(approval(false))),
        (format!("{path}/{exception}/end"), Some(json!({}))),
    ] {
        let payload = payload.map(|fields| {
            let mut sent = body("foreign", "foreign-1", fields).unwrap();
            sent["workspaceId"] = json!(foreign_workspace);
            sent
        });
        let missing = target.replace(&format!("/{id}/"), "/999999999/");
        let answer = call(app, &target, Some(&foreign), payload.clone()).await;
        assert_eq!(answer.0, StatusCode::NOT_FOUND, "{target}");
        assert_eq!(answer, call(app, &missing, Some(&foreign), payload).await);
    }

    for _ in 0..2 {
        let (status, approved) = call(
            app,
            &decision,
            Some(carol),
            body("carol", "carol-decides", approval(false)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{approved}");
        assert_eq!(approved["exception"]["state"], "approved");
    }

    // Alice may approve her own only once nobody else is left, and the decision says so.
    sqlx::query(
        "UPDATE workspace_members SET presets = '{contributor}'
         WHERE workspace_id = $1 AND member_id IN ('bob', 'carol')",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
    let (status, second) = call(
        app,
        &path,
        Some(alice),
        body(
            "alice",
            "exempt-2",
            json!({"subject": "Build servers", "reason": "Replaced soon.", "expiresOn": last_day}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["exception"]["decidableAs"], "single_operator");
    let (status, alone) = call(
        app,
        &format!(
            "{path}/{}/decision",
            second["exception"]["id"].as_str().unwrap()
        ),
        Some(alice),
        body("alice", "alone-1", approval(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alone}");
    assert_eq!(alone["exception"]["decision"]["singleOperator"], true);

    // Told once before the last day unless the person has left, over by itself after it.
    use open_compliance_controls::control_register::policies::exceptions::ending::sweep;
    let mut told = Vec::new();
    for (proposed, ends, state, active) in [
        (0, 20, "approved", true),
        (-15, 5, "approved", true),
        (-25, -1, "expired", true),
        (-15, 4, "approved", false),
    ] {
        sqlx::query(
            "UPDATE policy_directory_people SET active = $2, left_on = CASE WHEN NOT $2 THEN current_date END,
                    left_at = CASE WHEN NOT $2 THEN statement_timestamp() END
             WHERE id = $1::bigint",
        )
        .bind(&person)
        .bind(active)
        .execute(pool)
        .await
        .unwrap();
        // What was recorded cannot be moved in time, so each stage is a copy with its own days.
        let copy: String = sqlx::query_scalar(
            "WITH copy AS (
                 INSERT INTO policy_exceptions (workspace_id, policy_id, policy_revision, person_id, subject, reason,
                     expires_on, proposed_at, proposed_by_member_id, request_id)
                 SELECT workspace_id, policy_id, policy_revision, person_id, subject, reason, $4::date,
                        statement_timestamp() + make_interval(days => $3), proposed_by_member_id, 'copy-' || $4
                 FROM policy_exceptions WHERE workspace_id = $1 AND id = $2::bigint RETURNING id
             )
             INSERT INTO policy_exception_decisions (workspace_id, exception_id, decision, reason, decided_at,
                 decided_by_member_id, request_id)
             SELECT decision.workspace_id, copy.id, decision.decision, decision.reason,
                    statement_timestamp() + make_interval(days => $3), decision.decided_by_member_id, 'copy-' || $4
             FROM copy, policy_exception_decisions decision
             WHERE decision.workspace_id = $1 AND decision.exception_id = $2::bigint
             RETURNING exception_id::text",
        )
        .bind(workspace)
        .bind(&exception)
        .bind(proposed)
        .bind(utc_day(pool, ends).await)
        .fetch_one(pool)
        .await
        .unwrap();
        sweep(pool, Some(workspace)).await.unwrap();
        sweep(pool, Some(workspace)).await.unwrap();
        let (status, page) = call(app, &path, Some(alice), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let listed = page["exceptions"].as_array().unwrap();
        let shown = listed.iter().find(|shown| shown["id"] == copy.as_str());
        assert_eq!(shown.unwrap()["state"], state, "{page}");
        let events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM notification_events
             WHERE workspace_id = $1 AND event_kind = 'policy_exception_ending'",
        )
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap();
        told.push(events);
    }
    assert_eq!(told, [0, 1, 1, 1]);

    // What was decided stays as it was.
    let changed = sqlx::query(
        "UPDATE policy_exception_decisions SET decision = 'rejected' WHERE workspace_id = $1",
    )
    .bind(workspace)
    .execute(pool)
    .await;
    assert!(changed.is_err());

    // A proposal nobody can reject, because the only approver left made it or its proposer is gone, is ended by
    // an administrator and by no other manager of the program.
    sqlx::query(
        "UPDATE workspace_members SET presets = CASE member_id
             WHEN 'bob' THEN '{compliance_manager}' ELSE '{administrator,compliance_manager}' END::member_preset[]
         WHERE workspace_id = $1 AND member_id IN ('bob', 'carol')",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
    let left = json!({"subject": "Old laptops", "reason": "Replaced soon.", "expiresOn": last_day});
    let (status, stuck) = call(app, &path, Some(alice), body("alice", "exempt-3", left)).await;
    assert_eq!(status, StatusCode::CREATED, "{stuck}");
    let end = format!("{path}/{}/end", stuck["exception"]["id"].as_str().unwrap());
    let refused = call(app, &end, Some(bob), body("bob", "end-1", json!({}))).await;
    assert_eq!(
        refused,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "not_exception_proposer"})
        )
    );
    let (status, ended) = call(app, &end, Some(carol), body("carol", "end-1", json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["exception"]["state"], "withdrawn");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn migration_0218_preserves_existing_explicit_review_dates() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_policy_0218", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < 218)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO workspaces (id) VALUES ('ws-0218');
             INSERT INTO program_policies (workspace_id, created_by_member_id, request_id, owner_member_id, review_interval_months)
                 VALUES ('ws-0218', 'alice', 'pol-pub', 'alice', 12),
                        ('ws-0218', 'alice', 'pol-per', 'alice', 12);
             INSERT INTO program_policy_revisions (workspace_id, policy_id, revision, title, content, created_by_member_id)
                 SELECT 'ws-0218', id, 1, 'Policy ' || request_id, 'Body', 'alice'
                 FROM program_policies WHERE workspace_id = 'ws-0218';
             INSERT INTO program_policy_reviews (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
                 SELECT 'ws-0218', id, 1, 'approved', 'Approved', 'bob', 'rev-' || request_id
                 FROM program_policies WHERE workspace_id = 'ws-0218';
             INSERT INTO program_policy_publications (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from, next_review_on)
                 SELECT 'ws-0218', id, 1, 'bob', 'pub-' || request_id,
                        (statement_timestamp() AT TIME ZONE 'UTC')::date - 10,
                        CASE WHEN request_id = 'pol-pub' THEN DATE '2027-03-01' ELSE DATE '2027-02-01' END
                 FROM program_policies WHERE workspace_id = 'ws-0218';
             INSERT INTO program_policy_periodic_reviews (workspace_id, policy_id, revision, next_review_on, note, reviewed_by_member_id, request_id)
                 SELECT 'ws-0218', id, 1, DATE '2027-05-01', 'Reviewed', 'bob', 'per-1'
                 FROM program_policies WHERE workspace_id = 'ws-0218' AND request_id = 'pol-per';",
        )
        .execute(&pool)
        .await
        .unwrap();
        full.run(&pool).await.unwrap();
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT p.request_id, s.next_review_on::text
             FROM program_policy_review_schedule s
             JOIN program_policies p ON (p.workspace_id, p.id) = (s.workspace_id, s.policy_id)
             WHERE s.workspace_id = 'ws-0218'
             ORDER BY p.request_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                ("pol-per".to_owned(), "2027-05-01".to_owned()),
                ("pol-pub".to_owned(), "2027-03-01".to_owned()),
            ]
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reschedule_keeps_original_publisher_and_request_records_append_only_rows_and_validates_year()
 {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let rescheduler = sign_in(&pool, &app, &workspace, "rescheduler", Role::Operator).await;

    let (status, created) = call(
        &app,
        POLICIES,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "resched-create",
            "title": "Incident response policy",
            "content": "Respond to security incidents promptly."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let id_num = id.parse::<i64>().unwrap();
    let policy_path = format!("{POLICIES}/{id}");
    let day_30 = utc_day(&pool, 30).await;
    let day_20 = utc_day(&pool, 20).await;
    let day_15 = utc_day(&pool, 15).await;
    let day_10 = utc_day(&pool, 10).await;

    let review_body = json!({
        "workspaceId": workspace,
        "memberId": "approver",
        "requestId": "approve-sched-586-5",
        "decision": "approved",
        "reason": "Scheduled for +30d.",
        "effectiveFrom": day_30
    });
    let (status, approved) = call(
        &app,
        &format!("{policy_path}/revisions/1/review"),
        Some(&approver),
        Some(review_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");

    // Reschedule 1 (+20d) by a different operator, then Reschedule 2 (+10d).
    let resched_1 = json!({
        "workspaceId": workspace,
        "memberId": "rescheduler",
        "requestId": "resched-1",
        "effectiveFrom": day_20
    });
    let (status, moved_1) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&rescheduler),
        Some(resched_1.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved_1}");
    assert_eq!(moved_1["revision"]["publication"]["effectiveFrom"], day_20);
    assert_eq!(
        moved_1["revision"]["publication"]["publishedByMemberId"],
        "approver"
    );

    let resched_2 = json!({
        "workspaceId": workspace,
        "memberId": "rescheduler",
        "requestId": "resched-2",
        "effectiveFrom": day_10
    });
    let (status, moved_2) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&rescheduler),
        Some(resched_2),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved_2}");
    assert_eq!(moved_2["revision"]["publication"]["effectiveFrom"], day_10);
    assert_eq!(
        moved_2["revision"]["publication"]["publishedByMemberId"],
        "approver"
    );

    // Original publisher and request_id stay intact; both reschedule rows are persisted.
    let (pub_by, pub_req): (String, String) = sqlx::query_as(
        "SELECT published_by_member_id, request_id
         FROM program_policy_publications
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&workspace)
    .bind(id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pub_by, "approver");
    assert_eq!(pub_req, "approve-sched-586-5");

    let reschedule_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_policy_publication_reschedules
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1",
    )
    .bind(&workspace)
    .bind(id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reschedule_count, 2);

    // Delayed retry of resched-1 returns 200 without reverting effectiveFrom back to +20d.
    let (status, replay_resched_1) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&rescheduler),
        Some(resched_1),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay_resched_1}");
    assert_eq!(
        replay_resched_1["revision"]["publication"]["effectiveFrom"],
        day_10
    );

    // Reusing resched-1 with a different date returns 409 request_id_reused.
    let (status, reused_resched_1) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&rescheduler),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "rescheduler",
            "requestId": "resched-1",
            "effectiveFrom": day_15
        })),
    )
    .await;
    assert_eq!(
        (status, reused_resched_1),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Delayed retry of the original review+schedule request still replays 200.
    let (status, replay_review) = call(
        &app,
        &format!("{policy_path}/revisions/1/review"),
        Some(&approver),
        Some(review_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay_review}");
    assert_eq!(
        replay_review["revision"]["publication"]["effectiveFrom"],
        day_10
    );

    // Reusing the original review requestId with a different effectiveFrom conflicts.
    let (status, conflict_review) = call(
        &app,
        &format!("{policy_path}/revisions/1/review"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-sched-586-5",
            "decision": "approved",
            "reason": "Scheduled for +30d.",
            "effectiveFrom": day_15
        })),
    )
    .await;
    assert_eq!(
        (status, conflict_review),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Computed next_review_on past year 9999 returns 400 invalid_request on both reschedule and initial publish.
    let (status, _) = call(
        &app,
        &format!("{policy_path}/governance"),
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "reviewIntervalMonths": 1200
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, overflow_resched) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&rescheduler),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "rescheduler",
            "requestId": "resched-overflow",
            "effectiveFrom": "9950-01-01"
        })),
    )
    .await;
    assert_eq!(
        (status, overflow_resched),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    let (status, pol2) = call(
        &app,
        POLICIES,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "overflow-create",
            "title": "Far future policy",
            "content": "Tests year bounds."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let pol2_id = pol2["revision"]["policyId"].as_str().unwrap();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol2_id}/governance"),
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "reviewIntervalMonths": 1200
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, overflow_pub) = call(
        &app,
        &format!("{POLICIES}/{pol2_id}/revisions/1/review"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "approve-overflow",
            "decision": "approved",
            "reason": "Too far ahead.",
            "effectiveFrom": "9950-01-01"
        })),
    )
    .await;
    assert_eq!(
        (status, overflow_pub),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
}
