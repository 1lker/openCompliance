use std::collections::BTreeSet;

use super::*;
use crate::capabilities::Preset;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const REASSIGN_OWNER: &str = "/api/controls/reassign-owner";

async fn setup() -> (PgPool, AppState, Router) {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    (pool, state, app)
}

async fn sign_in_presets(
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

async fn create_control(
    app: &Router,
    workspace: &str,
    actor: (&str, &str),
    request_id: &str,
    title: &str,
    owner: &str,
    extra: Value,
) -> String {
    let mut body = json!({
        "workspaceId": workspace,
        "memberId": actor.0,
        "requestId": request_id,
        "title": title,
        "objective": "Keep the control operating consistently.",
        "scope": "Production systems",
        "ownerMemberId": owner,
        "applicability": "applicable",
        "nextReviewOn": "2027-03-01",
    });
    if let Some(fields) = extra.as_object() {
        body.as_object_mut().unwrap().extend(fields.clone());
    }
    let (status, created) = call(app, CONTROLS, Some(actor.1), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

fn bulk_body(
    workspace: &str,
    actor: &str,
    request_id: &str,
    control_ids: &[String],
    owner: &str,
) -> Value {
    json!({
        "workspaceId": workspace,
        "memberId": actor,
        "requestId": request_id,
        "controlIds": control_ids,
        "ownerMemberId": owner,
    })
}

async fn control_revisions(app: &Router, cookie: &str, control_id: &str) -> Value {
    let (status, body) = call(
        app,
        &format!("{CONTROLS}/{control_id}/revisions"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_reassign_owner_revises_ten_controls_and_skips_unchanged() {
    let (pool, _state, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let manager = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "manager",
        &[Preset::ComplianceManager],
    )
    .await;
    let admin = sign_in_presets(&pool, &app, &workspace, "admin", &[Preset::Administrator]).await;
    let _alice = sign_in_presets(&pool, &app, &workspace, "alice", &[Preset::ControlOwner]).await;
    let _carol = sign_in_presets(&pool, &app, &workspace, "carol", &[Preset::ControlOwner]).await;
    let _bob = sign_in_presets(&pool, &app, &workspace, "bob", &[Preset::ComplianceManager]).await;
    let _departing =
        sign_in_presets(&pool, &app, &workspace, "departing", &[Preset::Contributor]).await;

    let mut ten_ids = Vec::with_capacity(10);
    for index in 0..10 {
        let id = create_control(
            &app,
            &workspace,
            ("manager", &manager),
            &format!("bulk-ctrl-{index}"),
            &format!("Bulk control {index:02}"),
            "alice",
            json!({}),
        )
        .await;
        ten_ids.push(id);
    }

    // 1. Reassign 10 controls from Alice to Carol: 201 Created, 10 new revisions & activity entries.
    let (status, outcome) = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager),
        Some(bulk_body(
            &workspace,
            "manager",
            "reassign-ten",
            &ten_ids,
            "carol",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(outcome["access"]["memberId"], "manager");
    assert_eq!(outcome["skipped"], json!([]));
    let expected_updated: Vec<Value> = ten_ids
        .iter()
        .map(|id| json!({"id": id, "revision": 2}))
        .collect();
    assert_eq!(outcome["updated"], json!(expected_updated));

    for control_id in &ten_ids {
        let history = control_revisions(&app, &manager, control_id).await;
        let revisions = history["revisions"].as_array().unwrap();
        assert_eq!(revisions.len(), 2, "{history}");
        let latest = &revisions[0];
        assert_eq!(latest["revision"], 2);
        assert_eq!(latest["ownerMemberId"], "carol");
        assert_eq!(latest["owner"]["id"], "carol");
        assert_eq!(latest["revisedByMemberId"], "manager");
        let changes = latest["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1, "{latest}");
        assert_eq!(changes[0]["field"], "owner");
        assert_eq!(changes[0]["before"]["id"], "alice");
        assert_eq!(changes[0]["after"]["id"], "carol");
    }

    let (status, activity) = call(&app, "/api/workspace/activity", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let revised_events: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "control_revised")
        .collect();
    assert_eq!(revised_events.len(), 10, "{activity}");
    let revised_ids: BTreeSet<String> = revised_events
        .iter()
        .map(|event| {
            assert_eq!(event["controlRevision"], 2);
            assert_eq!(event["memberId"], "manager");
            event["controlId"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(revised_ids, ten_ids.iter().cloned().collect());

    // 2. Already-owned control is skipped with reason "unchanged" and zero extra revision/activity.
    let extra_alice = create_control(
        &app,
        &workspace,
        ("manager", &manager),
        "mixed-alice",
        "Mixed owner control",
        "alice",
        json!({}),
    )
    .await;
    let already_carol = ten_ids[0].clone();
    let (status, mixed) = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager),
        Some(bulk_body(
            &workspace,
            "manager",
            "reassign-mixed",
            &[already_carol.clone(), extra_alice.clone()],
            "carol",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mixed}");
    assert_eq!(
        mixed["updated"],
        json!([{"id": extra_alice, "revision": 2}])
    );
    assert_eq!(
        mixed["skipped"],
        json!([{"id": already_carol, "reason": "unchanged"}])
    );
    assert_eq!(
        control_revisions(&app, &manager, &already_carol).await["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let skipped_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'control_revised' AND control_id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&already_carol)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(skipped_events, 1);

    // 3. Control with a deactivated evidence_assignee_member_id still reassigns cleanly.
    let scheduled = create_control(
        &app,
        &workspace,
        ("manager", &manager),
        "scheduled-departing",
        "Periodic manual control",
        "alice",
        json!({
            "evidenceCadence": "periodic_manual",
            "evidenceInterval": "quarterly",
            "evidenceGraceDays": 10,
            "evidenceAssigneeMemberId": "departing",
        }),
    )
    .await;
    crate::members::codes::revoke(&pool, &workspace, "departing")
        .await
        .unwrap();
    let (status, moved_scheduled) = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager),
        Some(bulk_body(
            &workspace,
            "manager",
            "reassign-departing-assignee",
            std::slice::from_ref(&scheduled),
            "bob",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved_scheduled}");
    assert_eq!(
        moved_scheduled["updated"],
        json!([{"id": scheduled, "revision": 2}])
    );
    let scheduled_history = control_revisions(&app, &manager, &scheduled).await;
    assert_eq!(scheduled_history["revisions"][0]["ownerMemberId"], "bob");
    assert_eq!(
        scheduled_history["revisions"][0]["evidenceAssigneeMemberId"],
        "departing"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_reassign_owner_is_idempotent_and_rejects_invalid_batches() {
    let (pool, _state, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let manager = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "manager",
        &[Preset::ComplianceManager],
    )
    .await;
    let _alice = sign_in_presets(&pool, &app, &workspace, "alice", &[Preset::ControlOwner]).await;
    let _carol = sign_in_presets(&pool, &app, &workspace, "carol", &[Preset::ControlOwner]).await;
    let _bob = sign_in_presets(&pool, &app, &workspace, "bob", &[Preset::ControlOwner]).await;

    let mut all_ids = Vec::with_capacity(PAGE_SIZE + 1);
    for index in 0..=PAGE_SIZE {
        let id = create_control(
            &app,
            &workspace,
            ("manager", &manager),
            &format!("limit-ctrl-{index}"),
            &format!("Limit control {index:02}"),
            "alice",
            json!({}),
        )
        .await;
        all_ids.push(id);
    }

    // 1. Validation: 0 IDs, 31 IDs (> PAGE_SIZE), duplicate ID, malformed IDs, bad IDs, unknown fields.
    let invalid = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    for (label, payload) in [
        (
            "empty",
            bulk_body(&workspace, "manager", "bad-empty", &[], "carol"),
        ),
        (
            "thirty-one",
            bulk_body(&workspace, "manager", "bad-31", &all_ids, "carol"),
        ),
        (
            "duplicate",
            bulk_body(
                &workspace,
                "manager",
                "bad-dup",
                &[all_ids[0].clone(), all_ids[0].clone()],
                "carol",
            ),
        ),
        (
            "non-numeric",
            bulk_body(
                &workspace,
                "manager",
                "bad-alpha",
                &["not-a-number".to_owned()],
                "carol",
            ),
        ),
        (
            "zero-id",
            bulk_body(
                &workspace,
                "manager",
                "bad-zero",
                &["0".to_owned()],
                "carol",
            ),
        ),
        (
            "negative-id",
            bulk_body(
                &workspace,
                "manager",
                "bad-neg",
                &["-1".to_owned()],
                "carol",
            ),
        ),
        (
            "bad-request-id",
            bulk_body(&workspace, "manager", "bad id!", &all_ids[..1], "carol"),
        ),
        (
            "bad-owner-id",
            bulk_body(&workspace, "manager", "bad-owner", &all_ids[..1], "bad id!"),
        ),
        (
            "unknown-field",
            json!({
                "workspaceId": workspace,
                "memberId": "manager",
                "requestId": "bad-unknown",
                "controlIds": &all_ids[..1],
                "ownerMemberId": "carol",
                "unexpected": true,
            }),
        ),
    ] {
        assert_eq!(
            call(&app, REASSIGN_OWNER, Some(&manager), Some(payload)).await,
            invalid,
            "{label}"
        );
    }

    // 2. Exact PAGE_SIZE (30) batch succeeds, and exact retry returns 200 OK with identical outcome.
    let thirty = all_ids[..PAGE_SIZE].to_vec();
    let batch = bulk_body(&workspace, "manager", "idem-30", &thirty, "carol");
    let (left, right) = tokio::join!(
        call(&app, REASSIGN_OWNER, Some(&manager), Some(batch.clone())),
        call(&app, REASSIGN_OWNER, Some(&manager), Some(batch.clone())),
    );
    let (created, replayed) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.1);
    assert_eq!(replayed, (StatusCode::OK, created.1.clone()));
    assert_eq!(created.1["updated"].as_array().unwrap().len(), PAGE_SIZE);

    // Sequential retry also replays 200 OK with zero extra revisions.
    assert_eq!(
        call(&app, REASSIGN_OWNER, Some(&manager), Some(batch)).await,
        (StatusCode::OK, created.1)
    );
    let revision_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_control_revisions WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revision_rows, PAGE_SIZE as i64);

    // 3. Reusing the requestId with a different owner or control list returns 409 request_id_reused.
    let reused = (StatusCode::CONFLICT, json!({"error": "request_id_reused"}));
    assert_eq!(
        call(
            &app,
            REASSIGN_OWNER,
            Some(&manager),
            Some(bulk_body(&workspace, "manager", "idem-30", &thirty, "bob")),
        )
        .await,
        reused
    );
    assert_eq!(
        call(
            &app,
            REASSIGN_OWNER,
            Some(&manager),
            Some(bulk_body(
                &workspace,
                "manager",
                "idem-30",
                &all_ids[..1],
                "carol",
            )),
        )
        .await,
        reused
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_reassign_owner_is_atomic_and_enforces_eligibility_and_auth() {
    let (pool, state, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let manager = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "manager",
        &[Preset::ComplianceManager],
    )
    .await;
    let _other_manager = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "other-manager",
        &[Preset::ComplianceManager],
    )
    .await;
    let owner_only =
        sign_in_presets(&pool, &app, &workspace, "alice", &[Preset::ControlOwner]).await;
    let admin_only =
        sign_in_presets(&pool, &app, &workspace, "ada", &[Preset::Administrator]).await;
    let contributor =
        sign_in_presets(&pool, &app, &workspace, "cara", &[Preset::Contributor]).await;
    let _former = sign_in_presets(&pool, &app, &workspace, "former", &[Preset::ControlOwner]).await;
    crate::members::codes::revoke(&pool, &workspace, "former")
        .await
        .unwrap();
    let reviewer = sign_in(&pool, &app, &workspace, "ruth", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tara", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "paul", Role::Participant).await;
    let foreign = sign_in(
        &pool,
        &app,
        &foreign_workspace,
        "foreign-op",
        Role::Operator,
    )
    .await;

    let own_control = create_control(
        &app,
        &workspace,
        ("manager", &manager),
        "atomic-own",
        "Atomic own control",
        "alice",
        json!({}),
    )
    .await;
    let foreign_control = create_control(
        &app,
        &foreign_workspace,
        ("foreign-op", &foreign),
        "atomic-foreign",
        "Atomic foreign control",
        "foreign-op",
        json!({}),
    )
    .await;

    let not_found = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));

    // 1. Atomic 404 when any control ID is missing or belongs to another workspace.
    let missing_resp = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager),
        Some(bulk_body(
            &workspace,
            "manager",
            "atomic-missing",
            &[own_control.clone(), i64::MAX.to_string()],
            "manager",
        )),
    )
    .await;
    assert_eq!(missing_resp, not_found);
    let foreign_resp = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager),
        Some(bulk_body(
            &workspace,
            "manager",
            "atomic-foreign-id",
            &[own_control.clone(), foreign_control],
            "manager",
        )),
    )
    .await;
    assert_eq!(foreign_resp, missing_resp);
    // Wrong workspaceId in body also answers 404.
    assert_eq!(
        call(
            &app,
            REASSIGN_OWNER,
            Some(&manager),
            Some(bulk_body(
                &foreign_workspace,
                "manager",
                "wrong-ws",
                std::slice::from_ref(&own_control),
                "manager",
            )),
        )
        .await,
        not_found
    );

    // 2. Target owner eligibility: unknown, deactivated, foreign, and non-control-owner roles -> 404.
    for ineligible in [
        "nobody",
        "former",
        "foreign-op",
        "cara",
        "ada",
        "ruth",
        "tara",
        "paul",
    ] {
        assert_eq!(
            call(
                &app,
                REASSIGN_OWNER,
                Some(&manager),
                Some(bulk_body(
                    &workspace,
                    "manager",
                    &format!("ineligible-{ineligible}"),
                    std::slice::from_ref(&own_control),
                    ineligible,
                )),
            )
            .await,
            not_found,
            "ineligible target {ineligible}"
        );
    }

    // 3. Auth/scope checks: 401 unauthenticated, 403 roles/presets, bad origin, session mismatch.
    let valid_payload = bulk_body(
        &workspace,
        "manager",
        "auth-check",
        std::slice::from_ref(&own_control),
        "manager",
    );
    assert_eq!(
        call(&app, REASSIGN_OWNER, None, Some(valid_payload.clone())).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error": "sign_in_required"})
        )
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for (member, cookie) in [
        ("alice", &owner_only),
        ("ada", &admin_only),
        ("cara", &contributor),
        ("ruth", &reviewer),
        ("tara", &tester),
        ("paul", &participant),
    ] {
        assert_eq!(
            call(
                &app,
                REASSIGN_OWNER,
                Some(cookie),
                Some(bulk_body(
                    &workspace,
                    member,
                    &format!("role-{member}"),
                    std::slice::from_ref(&own_control),
                    "manager",
                )),
            )
            .await,
            wrong_role,
            "caller {member}"
        );
    }
    let bad_origin = Request::post(REASSIGN_OWNER)
        .header(header::ORIGIN, "http://127.0.0.1:3009")
        .header(header::COOKIE, &manager)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(valid_payload.to_string()))
        .unwrap();
    let bad_origin_resp = app.clone().oneshot(bad_origin).await.unwrap();
    assert_eq!(bad_origin_resp.status(), StatusCode::FORBIDDEN);

    assert_eq!(
        call(
            &app,
            REASSIGN_OWNER,
            Some(&manager),
            Some(bulk_body(
                &workspace,
                "other-manager",
                "binding-mismatch",
                std::slice::from_ref(&own_control),
                "manager",
            )),
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );

    // Public demo mode refuses the route as 404.
    let demo = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(
        call(&demo, REASSIGN_OWNER, Some(&manager), Some(valid_payload)).await,
        not_found
    );

    // Confirm zero controls were modified and zero batch/revision/activity rows were recorded.
    let history = control_revisions(&app, &manager, &own_control).await;
    assert_eq!(history["revisions"].as_array().unwrap().len(), 1);
    assert_eq!(history["revisions"][0]["ownerMemberId"], "alice");
    let written: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM program_control_revisions WHERE workspace_id = $1)
              + (SELECT count(*) FROM program_control_owner_batches WHERE workspace_id = $1)
              + (SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND kind = 'control_revised')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(written, 0);

    // Because the earlier missing-ID request rolled back atomically, its requestId is still free.
    let (status, succeeded) = call(
        &app,
        REASSIGN_OWNER,
        Some(&manager),
        Some(bulk_body(
            &workspace,
            "manager",
            "atomic-missing",
            std::slice::from_ref(&own_control),
            "manager",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{succeeded}");
    assert_eq!(
        succeeded["updated"],
        json!([{"id": own_control, "revision": 2}])
    );
}
