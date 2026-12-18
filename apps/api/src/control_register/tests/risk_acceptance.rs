use chrono::{Days, NaiveDate};

use super::*;

const RISKS: &str = "/api/program/risks";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn signed_app(pool: &PgPool) -> Router {
    crate::handoff_package::signed_app(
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

/// Today's calendar date in UTC on the database clock, read once per test.
async fn db_today_utc(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar::<_, NaiveDate>("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A UTC date `days` after `base`, as the API writes dates.
fn plus_days(base: NaiveDate, days: u64) -> String {
    base.checked_add_days(Days::new(days)).unwrap().to_string()
}

/// Raw GET returning status and exact response bytes for byte-identical 404 checks.
async fn raw_get(app: &Router, path: &str, cookie: &str) -> (StatusCode, Vec<u8>) {
    let request = Request::get(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

/// Raw POST returning status and exact response bytes for byte-identical 404/409 checks.
async fn raw_post(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let request = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn record_risk(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    request: &str,
    owner: &str,
    strategy: &str,
) -> Value {
    let (status, created) = call(
        app,
        RISKS,
        Some(cookie),
        Some(json!({
            "workspaceId":workspace,"memberId":member,"requestId":request,
            "title":format!("Risk {request}"),"riskStatement":"A provider outage could delay payouts.",
            "ownerMemberId":owner,"likelihood":"low","impact":"medium",
            "treatment":{"strategy":strategy,"rationale":"Retained exposure is reviewed monthly."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["risk"]["acceptance"], Value::Null);
    created["risk"].clone()
}

fn proposal(
    workspace: &str,
    member: &str,
    request: &str,
    revision: &Value,
    review_on: &str,
) -> Value {
    json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,"expectedRevision":revision,
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
        "reason":" Residual exposure sits below the approved threshold. ","reviewOn":review_on
    })
}

fn decision(
    workspace: &str,
    member: &str,
    request: &str,
    kind: &str,
    single_operator: bool,
) -> Value {
    json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,"decision":kind,
        "reason":"Reviewed against the risk appetite statement.","singleOperator":single_operator
    })
}

/// The newest activity event of `kind` the member can read.
async fn activity_event(app: &Router, cookie: &str, kind: &str) -> Value {
    let (status, page) = call(app, "/api/workspace/activity", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == kind)
        .cloned()
        .unwrap_or_else(|| panic!("no {kind} event in {page}"))
}

/// Every My work item of `kind` the member is asked to do, across the groups.
async fn work_items(app: &Router, cookie: &str, kind: &str) -> Vec<Value> {
    let (status, work) = call(app, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap().clone())
        .filter(|item| item["kind"] == kind)
        .collect()
}

/// My work items of `kind` placed specifically in `group_name` (and asserts none appear in other groups).
async fn work_items_in_group(
    app: &Router,
    cookie: &str,
    group_name: &str,
    kind: &str,
) -> Vec<Value> {
    let (status, work) = call(app, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let groups = work["groups"].as_object().unwrap();
    for (name, group) in groups {
        if name != group_name {
            let misplaced: Vec<_> = group["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["kind"] == kind)
                .collect();
            assert!(
                misplaced.is_empty(),
                "found {kind} in unexpected group {name}: {misplaced:?}"
            );
        }
    }
    groups[group_name]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == kind)
        .cloned()
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_owner_accepts_residual_risk_and_non_owners_are_refused() {
    let pool = database().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let recorder = sign_in(&pool, &app, &workspace, "recorder", Role::Operator).await;
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    // The risk owner can accept even when they do not hold program management or approval presets.
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'owner'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let other_manager = sign_in(&pool, &app, &workspace, "other-manager", Role::Operator).await;
    let auditor = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "owner", Role::Operator).await;

    let mitigate_risk = record_risk(
        &app, &recorder, &workspace, "recorder", "mitigate", "owner", "mitigate",
    )
    .await;
    let accept_risk = record_risk(
        &app, &recorder, &workspace, "recorder", "accept-1", "owner", "accept",
    )
    .await;
    let second_risk = record_risk(
        &app, &recorder, &workspace, "recorder", "accept-2", "owner", "accept",
    )
    .await;
    let third_risk = record_risk(
        &app, &recorder, &workspace, "recorder", "accept-3", "owner", "accept",
    )
    .await;
    assert_eq!(accept_risk["ownerAcceptance"], Value::Null);

    let accept_id = accept_risk["id"].as_str().unwrap();
    let mitigate_id = mitigate_risk["id"].as_str().unwrap();
    let second_id = second_risk["id"].as_str().unwrap();
    let third_id = third_risk["id"].as_str().unwrap();
    let owner_path = format!("{RISKS}/{accept_id}/owner-acceptance");
    let body = |workspace: &str, member: &str, request: &str, expected_revision: i32| {
        json!({
            "workspaceId": workspace, "memberId": member,
            "requestId": request, "expectedRevision": expected_revision
        })
    };

    // External roles are refused at the route guard; internal non-owners get not_risk_owner.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for (cookie, member) in [(&auditor, "auditor"), (&tester, "tester")] {
        assert_eq!(
            call(
                &app,
                &owner_path,
                Some(cookie),
                Some(body(&workspace, member, "ext", 1))
            )
            .await,
            wrong_role,
            "{member}"
        );
    }
    let not_owner = (StatusCode::FORBIDDEN, json!({"error": "not_risk_owner"}));
    for (cookie, member) in [(&recorder, "recorder"), (&other_manager, "other-manager")] {
        assert_eq!(
            call(
                &app,
                &owner_path,
                Some(cookie),
                Some(body(&workspace, member, "non-owner", 1))
            )
            .await,
            not_owner,
            "{member}"
        );
    }
    assert_eq!(
        call(
            &app,
            &owner_path,
            Some(&owner),
            Some(body(&workspace, "recorder", "mismatch", 1))
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );
    assert_eq!(
        call(
            &app,
            &owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "bad request id!", 1))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    assert_eq!(
        call(
            &app,
            &owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "zero-rev", 0))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // Cross-workspace and missing risk return byte-identical 404.
    let missing_accept = raw_post(
        &app,
        &format!("{RISKS}/999999999/owner-acceptance"),
        &foreign,
        body(&foreign_workspace, "owner", "missing", 1),
    )
    .await;
    let foreign_accept = raw_post(
        &app,
        &owner_path,
        &foreign,
        body(&foreign_workspace, "owner", "foreign", 1),
    )
    .await;
    assert_eq!(missing_accept.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_accept, missing_accept);

    // Mitigate strategy and stale revision are refused.
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{mitigate_id}/owner-acceptance"),
            Some(&owner),
            Some(body(&workspace, "owner", "mitigate-accept", 1))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "treatment_not_accept"})
        )
    );
    assert_eq!(
        call(
            &app,
            &owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "stale-rev", 99))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    // The assigned risk owner accepts the residual risk.
    let (status, accepted) = call(
        &app,
        &owner_path,
        Some(&owner),
        Some(body(&workspace, "owner", "owner-accept-1", 1)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    let recorded = &accepted["risk"]["ownerAcceptance"];
    assert_eq!(recorded["riskRevision"], 1);
    assert_eq!(recorded["acceptedByMemberId"], "owner");
    assert_eq!(recorded["acceptedBy"]["id"], "owner");
    assert_eq!(recorded["acceptedBy"]["active"], true);
    assert!(DateTime::parse_from_rfc3339(recorded["acceptedAt"].as_str().unwrap()).is_ok());

    // Register and revision history both carry ownerAcceptance.
    let (status, register) = call(&app, RISKS, Some(&recorder), None).await;
    assert_eq!(status, StatusCode::OK, "{register}");
    let listed = register["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == accept_id)
        .unwrap();
    assert_eq!(&listed["ownerAcceptance"], recorded);

    let (status, history) = call(
        &app,
        &format!("{RISKS}/{accept_id}/revisions"),
        Some(&recorder),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(&history["revisions"][0]["ownerAcceptance"], recorded);

    // Exact replay answers 200 OK with the same ownerAcceptance; new request ID on same revision
    // conflicts with already_accepted; reusing the request ID on another risk conflicts with
    // request_id_reused.
    let (status, replayed) = call(
        &app,
        &owner_path,
        Some(&owner),
        Some(body(&workspace, "owner", "owner-accept-1", 1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["risk"], accepted["risk"]);

    assert_eq!(
        call(
            &app,
            &owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "owner-accept-second", 1))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "already_accepted"}))
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{second_id}/owner-acceptance"),
            Some(&owner),
            Some(body(&workspace, "owner", "owner-accept-1", 1))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    let second_owner_path = format!("{RISKS}/{second_id}/owner-acceptance");
    let third_owner_path = format!("{RISKS}/{third_id}/owner-acceptance");
    let (left, right) = tokio::join!(
        call(
            &app,
            &second_owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "race-owner-accept", 1))
        ),
        call(
            &app,
            &third_owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "race-owner-accept", 1))
        ),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::CONFLICT)
                | (StatusCode::CONFLICT, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    let loser = if left.0 == StatusCode::CONFLICT {
        left.1
    } else {
        right.1
    };
    assert_eq!(loser, json!({"error": "request_id_reused"}));

    // Reassessing the risk to revision 2 with a new owner clears ownerAcceptance on revision 2
    // while keeping revision 1's ownerAcceptance in history; the old owner is refused and the new
    // owner can accept revision 2.
    let (status, reassessed) = call(
        &app,
        &format!("{RISKS}/{accept_id}/revisions"),
        Some(&recorder),
        Some(json!({
            "workspaceId": workspace, "memberId": "recorder", "requestId": "reassess-owner",
            "expectedRevision": 1, "title": "Risk accept-1 reassessed",
            "riskStatement": "Residual exposure after reassessment.",
            "ownerMemberId": "other-manager", "likelihood": "low", "impact": "medium",
            "treatment": {"strategy": "accept", "rationale": "Retained exposure is reviewed monthly."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassessed}");
    assert_eq!(reassessed["risk"]["revision"], 2);
    assert_eq!(reassessed["risk"]["ownerAcceptance"], Value::Null);

    let (status, history) = call(
        &app,
        &format!("{RISKS}/{accept_id}/revisions"),
        Some(&recorder),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["revisions"][0]["revision"], 2);
    assert_eq!(history["revisions"][0]["ownerAcceptance"], Value::Null);
    assert_eq!(history["revisions"][1]["revision"], 1);
    assert_eq!(&history["revisions"][1]["ownerAcceptance"], recorded);

    assert_eq!(
        call(
            &app,
            &owner_path,
            Some(&owner),
            Some(body(&workspace, "owner", "old-owner-rev2", 2))
        )
        .await,
        not_owner
    );
    let (status, rev2_accepted) = call(
        &app,
        &owner_path,
        Some(&other_manager),
        Some(body(&workspace, "other-manager", "new-owner-rev2", 2)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev2_accepted}");
    assert_eq!(rev2_accepted["risk"]["ownerAcceptance"]["riskRevision"], 2);
    assert_eq!(
        rev2_accepted["risk"]["ownerAcceptance"]["acceptedByMemberId"],
        "other-manager"
    );

    // Database composite FK refuses an owner acceptance for a nonexistent revision.
    let missing_rev = sqlx::query(
        "INSERT INTO program_risk_owner_acceptances
             (workspace_id, risk_id, risk_revision, accepted_by_member_id, request_id)
         VALUES ($1, $2, 99, 'other-manager', 'db-fk-check')",
    )
    .bind(&workspace)
    .bind(accept_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        missing_rev
            .as_database_error()
            .unwrap()
            .is_foreign_key_violation(),
        "{missing_rev}"
    );
}

/// A risk owner without program management can list and read every risk they own (including its
/// treatment controls and treatment plan items), sees unaccepted `accept` risks in My work, records
/// their residual-risk acceptance, and receives byte-identical 404s for unowned, foreign-workspace,
/// and missing risks while revision history and management writes remain forbidden.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_owner_without_program_management_reads_and_accepts_only_owned_risks_and_sees_my_work()
{
    let pool = database().await;
    let app = signed_app(&pool);
    let today = db_today_utc(&pool).await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let contributor = sign_in(&pool, &app, &workspace, "contributor", Role::Operator).await;
    let admin = sign_in(&pool, &app, &workspace, "admin", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign_manager = sign_in(&pool, &app, &other_workspace, "foreign", Role::Operator).await;

    for (member_id, preset) in [
        ("owner", "control_owner"),
        ("contributor", "contributor"),
        ("admin", "administrator"),
    ] {
        sqlx::query(
            "UPDATE workspace_members SET presets = ARRAY[$3::member_preset]
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&workspace)
        .bind(member_id)
        .bind(preset)
        .execute(&pool)
        .await
        .unwrap();
    }

    let owned_accept = record_risk(
        &app,
        &manager,
        &workspace,
        "manager",
        "owned-accept",
        "owner",
        "accept",
    )
    .await;
    let owned_accept_id = owned_accept["id"].as_str().unwrap().to_owned();

    let owned_mitigate = record_risk(
        &app,
        &manager,
        &workspace,
        "manager",
        "owned-mitigate",
        "owner",
        "mitigate",
    )
    .await;
    let owned_mitigate_id = owned_mitigate["id"].as_str().unwrap().to_owned();

    let contributor_accept = record_risk(
        &app,
        &manager,
        &workspace,
        "manager",
        "contributor-accept",
        "contributor",
        "accept",
    )
    .await;
    let contributor_accept_id = contributor_accept["id"].as_str().unwrap().to_owned();

    let admin_accept = record_risk(
        &app,
        &manager,
        &workspace,
        "manager",
        "admin-accept",
        "admin",
        "accept",
    )
    .await;
    let admin_accept_id = admin_accept["id"].as_str().unwrap().to_owned();

    let manager_risk = record_risk(
        &app,
        &manager,
        &workspace,
        "manager",
        "manager-accept",
        "manager",
        "accept",
    )
    .await;
    let manager_risk_id = manager_risk["id"].as_str().unwrap().to_owned();

    let foreign_risk = record_risk(
        &app,
        &foreign_manager,
        &other_workspace,
        "foreign",
        "foreign-accept",
        "foreign",
        "accept",
    )
    .await;
    let foreign_risk_id = foreign_risk["id"].as_str().unwrap().to_owned();

    // Link a treatment control and a treatment item onto owned_accept so owner reads both sub-resources.
    let (status, control) = call(
        &app,
        "/api/controls",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace, "memberId": "manager", "requestId": "ctrl-for-risk",
            "title": "Payout failover review", "objective": "Review failover readiness.",
            "scope": "Payments", "ownerMemberId": "owner", "applicability": "applicable",
            "nextReviewOn": plus_days(today, 30)
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();

    let (status, linked_control) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/treatment-controls"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace, "memberId": "manager",
            "expectedRiskRevision": 1, "controlId": control_id, "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_control}");

    let (status, created_item) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/treatment-items"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace, "memberId": "manager", "requestId": "item-1",
            "title": "Document fallback SLA", "description": "Confirm manual payout SLA.",
            "ownerMemberId": "owner", "dueOn": plus_days(today, 14),
            "status": "open", "controlId": control_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_item}");

    // Seed 31 newer risks owned by manager so page-1 pagination proves ownership filtering runs
    // before LIMIT 31 (never hiding older risks owned by `owner`).
    for idx in 0..31 {
        record_risk(
            &app,
            &manager,
            &workspace,
            "manager",
            &format!("manager-filler-{idx}"),
            "manager",
            "mitigate",
        )
        .await;
    }

    // 1. List returns strictly owned risks for each non-manager preset, with accurate pagination.
    let (status, owner_list) = call(&app, RISKS, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    let owner_ids: Vec<&str> = owner_list["risks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|risk| risk["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        owner_ids,
        vec![owned_mitigate_id.as_str(), owned_accept_id.as_str()]
    );
    assert_eq!(owner_list["nextBefore"], Value::Null);

    let (status, contributor_list) = call(&app, RISKS, Some(&contributor), None).await;
    assert_eq!(status, StatusCode::OK, "{contributor_list}");
    assert_eq!(
        contributor_list["risks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|risk| risk["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![contributor_accept_id.as_str()]
    );

    let (status, admin_list) = call(&app, RISKS, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{admin_list}");
    assert_eq!(
        admin_list["risks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|risk| risk["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![admin_accept_id.as_str()]
    );

    // 2. Owner reads their risk detail, treatment controls, and treatment items.
    let (status, read_owned) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read_owned}");
    assert_eq!(read_owned["risk"]["id"], owned_accept_id);
    assert_eq!(
        read_owned["risk"]["treatment"]["rationale"],
        "Retained exposure is reviewed monthly."
    );
    assert_eq!(read_owned["risk"]["ownerAcceptance"], Value::Null);

    let (status, tc_page) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/treatment-controls"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tc_page}");
    assert_eq!(tc_page["links"].as_array().unwrap().len(), 1);
    assert_eq!(tc_page["links"][0]["controlId"], control_id);

    let (status, ti_page) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/treatment-items"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ti_page}");
    assert_eq!(ti_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(ti_page["items"][0]["title"], "Document fallback SLA");

    // 3. Unowned, foreign-workspace, and missing risks return byte-identical 404 across detail,
    //    treatment-controls, and treatment-items; malformed ID returns 400.
    for suffix in ["", "/treatment-controls", "/treatment-items"] {
        let missing = raw_get(&app, &format!("{RISKS}/9999999{suffix}"), &owner).await;
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::from_slice::<Value>(&missing.1).unwrap(),
            json!({"error": "not_found"})
        );
        for denied_id in [&manager_risk_id, &contributor_accept_id, &foreign_risk_id] {
            let denied = raw_get(&app, &format!("{RISKS}/{denied_id}{suffix}"), &owner).await;
            assert_eq!(denied, missing, "non-identical 404 for {denied_id}{suffix}");
        }
    }
    assert_eq!(
        call(&app, &format!("{RISKS}/not-a-number"), Some(&owner), None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // 4. External roles receive 403 role_not_allowed on all risk read endpoints; non-managers still
    //    receive 403 role_not_allowed on revision history, method, snapshots, and management writes.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for ext in [&reviewer, &tester, &participant] {
        for path in [
            RISKS.to_owned(),
            format!("{RISKS}/{owned_accept_id}"),
            format!("{RISKS}/{owned_accept_id}/treatment-controls"),
            format!("{RISKS}/{owned_accept_id}/treatment-items"),
        ] {
            assert_eq!(
                call(&app, &path, Some(ext), None).await,
                wrong_role,
                "{path}"
            );
        }
    }
    for path in [
        format!("{RISKS}/{owned_accept_id}/revisions"),
        format!("{RISKS}/method"),
        format!("{RISKS}/snapshots"),
    ] {
        assert_eq!(
            call(&app, &path, Some(&owner), None).await,
            wrong_role,
            "{path}"
        );
    }
    assert_eq!(
        call(
            &app,
            RISKS,
            Some(&owner),
            Some(json!({
                "workspaceId": workspace, "memberId": "owner", "requestId": "denied-create",
                "title": "Denied", "riskStatement": "Denied", "ownerMemberId": "owner"
            })),
        )
        .await,
        wrong_role
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{owned_accept_id}/revisions"),
            Some(&owner),
            Some(json!({
                "workspaceId": workspace, "memberId": "owner", "requestId": "denied-rev",
                "expectedRevision": 1, "title": "Denied", "riskStatement": "Denied",
                "ownerMemberId": "owner"
            })),
        )
        .await,
        wrong_role
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{owned_accept_id}/acceptances"),
            Some(&owner),
            Some(proposal(
                &workspace,
                "owner",
                "denied-prop",
                &json!(1),
                &plus_days(today, 30)
            )),
        )
        .await,
        wrong_role
    );

    // 5. My work lists unaccepted `accept` risks in `waiting` for their owners only (excluding mitigate).
    let owner_waiting = work_items_in_group(&app, &owner, "waiting", "risk_owner_acceptance").await;
    assert_eq!(owner_waiting.len(), 1, "{owner_waiting:?}");
    assert_eq!(owner_waiting[0]["id"], owned_accept_id);
    assert_eq!(owner_waiting[0]["primaryAction"], "accept_residual_risk");
    assert_eq!(owner_waiting[0]["revision"], 1);
    assert_eq!(owner_waiting[0]["dueOn"], Value::Null);
    assert_eq!(owner_waiting[0]["waitingSince"], today.to_string());

    let contributor_waiting =
        work_items_in_group(&app, &contributor, "waiting", "risk_owner_acceptance").await;
    assert_eq!(contributor_waiting.len(), 1, "{contributor_waiting:?}");
    assert_eq!(contributor_waiting[0]["id"], contributor_accept_id);

    let admin_waiting = work_items_in_group(&app, &admin, "waiting", "risk_owner_acceptance").await;
    assert_eq!(admin_waiting.len(), 1, "{admin_waiting:?}");
    assert_eq!(admin_waiting[0]["id"], admin_accept_id);

    // 6. Owner accepts residual risk -> disappears from My work and shows on detail read.
    let (status, accepted) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/owner-acceptance"),
        Some(&owner),
        Some(json!({
            "workspaceId": workspace, "memberId": "owner",
            "requestId": "owner-accept-r1", "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    assert_eq!(accepted["risk"]["ownerAcceptance"]["riskRevision"], 1);
    assert_eq!(
        accepted["risk"]["ownerAcceptance"]["acceptedByMemberId"],
        "owner"
    );

    let (status, read_after) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read_after}");
    assert_eq!(read_after["risk"]["ownerAcceptance"]["riskRevision"], 1);
    assert!(
        work_items_in_group(&app, &owner, "waiting", "risk_owner_acceptance")
            .await
            .is_empty()
    );

    // 7. Reassessment to rev 2 (same owner, still `accept`) puts it back in My work at revision 2.
    let (status, rev2) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/revisions"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace, "memberId": "manager", "requestId": "reassess-rev2",
            "expectedRevision": 1,
            "title": "Risk owned-accept rev 2",
            "riskStatement": "Updated exposure statement.",
            "ownerMemberId": "owner",
            "likelihood": "medium", "impact": "medium",
            "treatment": {"strategy": "accept", "rationale": "Updated rationale for rev 2."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev2}");

    let owner_waiting_rev2 =
        work_items_in_group(&app, &owner, "waiting", "risk_owner_acceptance").await;
    assert_eq!(owner_waiting_rev2.len(), 1, "{owner_waiting_rev2:?}");
    assert_eq!(owner_waiting_rev2[0]["id"], owned_accept_id);
    assert_eq!(owner_waiting_rev2[0]["revision"], 2);

    // 8. Reassigning ownership to `contributor` at rev 3 immediately removes read access & My work
    //    from `owner` (byte-identical 404) and grants both to `contributor`.
    let (status, rev3) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}/revisions"),
        Some(&manager),
        Some(json!({
            "workspaceId": workspace, "memberId": "manager", "requestId": "reassess-rev3",
            "expectedRevision": 2,
            "title": "Risk moved to contributor",
            "riskStatement": "Transferred to contributor.",
            "ownerMemberId": "contributor",
            "likelihood": "medium", "impact": "low",
            "treatment": {"strategy": "accept", "rationale": "Transferred residual risk."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev3}");

    assert!(
        work_items_in_group(&app, &owner, "waiting", "risk_owner_acceptance")
            .await
            .is_empty()
    );
    let missing_after = raw_get(&app, &format!("{RISKS}/9999999"), &owner).await;
    let moved_after = raw_get(&app, &format!("{RISKS}/{owned_accept_id}"), &owner).await;
    assert_eq!(moved_after, missing_after);

    let (status, contributor_read) = call(
        &app,
        &format!("{RISKS}/{owned_accept_id}"),
        Some(&contributor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contributor_read}");
    assert_eq!(contributor_read["risk"]["revision"], 3);
    let contributor_waiting_ids: Vec<String> =
        work_items_in_group(&app, &contributor, "waiting", "risk_owner_acceptance")
            .await
            .into_iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
    assert!(contributor_waiting_ids.contains(&owned_accept_id));
    assert!(contributor_waiting_ids.contains(&contributor_accept_id));
}

/// Only the proposer of a pending risk acceptance may withdraw it, recording who withdrew it and
/// when. Nobody else in the workspace can withdraw it, other workspaces see byte-identical 404,
/// a withdrawn proposal disappears from approvers' My work and cannot be decided, and a new
/// acceptance may be proposed afterward.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn proposer_can_withdraw_pending_acceptance_and_nobody_else_can() {
    let pool = database().await;
    let app = signed_app(&pool);
    let today = db_today_utc(&pool).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();

    let proposer = sign_in(&pool, &app, &workspace, "proposer", Role::Operator).await;
    let other_manager = sign_in(&pool, &app, &workspace, "other-mgr", Role::Operator).await;
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let contributor = sign_in(&pool, &app, &workspace, "contributor", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner','contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'contributor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let approver_only = sign_in(&pool, &app, &workspace, "approver-only", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['approver']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'approver-only'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let auditor = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "proposer", Role::Operator).await;

    let risk = record_risk(
        &app, &proposer, &workspace, "proposer", "risk-w1", "owner", "accept",
    )
    .await;
    let risk_id = risk["id"].as_str().unwrap();
    let propose_path = format!("{RISKS}/{risk_id}/acceptances");
    let review_on = plus_days(today, 90);

    let (status, proposed) = call(
        &app,
        &propose_path,
        Some(&proposer),
        Some(proposal(
            &workspace,
            "proposer",
            "prop-1",
            &risk["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let acceptance_id = proposed["risk"]["acceptance"]["id"].as_str().unwrap();
    let proposed_at = proposed["risk"]["acceptance"]["proposedAt"]
        .as_str()
        .unwrap()
        .to_owned();
    let withdraw_path = format!("{propose_path}/{acceptance_id}/withdraw");
    let decide_path = format!("{propose_path}/{acceptance_id}/decision");

    // Pending proposal appears in the independent approver's My work queue.
    let waiting_before =
        work_items_in_group(&app, &approver, "waiting", "risk_acceptance_decision").await;
    assert_eq!(waiting_before.len(), 1, "{waiting_before:?}");

    // Roles without MANAGE_PROGRAM receive 403 role_not_allowed.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for (cookie, member_id) in [
        (&auditor, "auditor"),
        (&contributor, "contributor"),
        (&approver_only, "approver-only"),
    ] {
        assert_eq!(
            call(
                &app,
                &withdraw_path,
                Some(cookie),
                Some(json!({
                    "workspaceId": workspace, "memberId": member_id, "requestId": "w-deny"
                })),
            )
            .await,
            wrong_role,
            "{member_id}"
        );
    }

    // Other program managers (including the risk owner and an independent approver) cannot withdraw
    // someone else's proposal: 403 not_acceptance_proposer.
    let not_proposer = (
        StatusCode::FORBIDDEN,
        json!({"error": "not_acceptance_proposer"}),
    );
    for (cookie, member_id) in [
        (&other_manager, "other-mgr"),
        (&owner, "owner"),
        (&approver, "approver"),
    ] {
        assert_eq!(
            call(
                &app,
                &withdraw_path,
                Some(cookie),
                Some(json!({
                    "workspaceId": workspace, "memberId": member_id, "requestId": "w-other"
                })),
            )
            .await,
            not_proposer,
            "{member_id}"
        );
    }

    // Another workspace sees a byte-identical 404 to a nonexistent risk/acceptance.
    let missing_withdraw = raw_post(
        &app,
        &format!("{RISKS}/999999999/acceptances/999999999/withdraw"),
        &foreign,
        json!({"workspaceId": foreign_workspace, "memberId": "proposer", "requestId": "w-miss"}),
    )
    .await;
    assert_eq!(missing_withdraw.0, StatusCode::NOT_FOUND);
    let foreign_withdraw = raw_post(
        &app,
        &withdraw_path,
        &foreign,
        json!({"workspaceId": foreign_workspace, "memberId": "proposer", "requestId": "w-for"}),
    )
    .await;
    assert_eq!(foreign_withdraw, missing_withdraw);
    let foreign_body_ws = raw_post(
        &app,
        &withdraw_path,
        &foreign,
        json!({"workspaceId": workspace, "memberId": "proposer", "requestId": "w-for2"}),
    )
    .await;
    assert_eq!(foreign_body_ws, missing_withdraw);

    // The proposer withdraws their pending proposal; who and when are recorded on the acceptance.
    let (status, withdrawn) = call(
        &app,
        &withdraw_path,
        Some(&proposer),
        Some(json!({
            "workspaceId": workspace, "memberId": "proposer", "requestId": "w-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["risk"]["acceptance"]["id"], acceptance_id);
    assert_eq!(withdrawn["risk"]["acceptance"]["state"], "withdrawn");
    assert_eq!(withdrawn["risk"]["acceptance"]["decision"], Value::Null);
    assert_eq!(
        withdrawn["risk"]["acceptance"]["withdrawal"]["withdrawnByMemberId"],
        "proposer"
    );
    assert_eq!(
        withdrawn["risk"]["acceptance"]["withdrawal"]["withdrawnBy"]["id"],
        "proposer"
    );
    let withdrawn_at = withdrawn["risk"]["acceptance"]["withdrawal"]["withdrawnAt"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        withdrawn_at >= proposed_at,
        "withdrawnAt {withdrawn_at} < proposedAt {proposed_at}"
    );

    // Withdrawal records a risk_acceptance_withdrawn event in Workspace Activity with proposer,
    // timestamp, risk target, and proposal metadata, filterable and searchable, and exportable.
    let withdrawn_event = activity_event(&app, &proposer, "risk_acceptance_withdrawn").await;
    assert_eq!(withdrawn_event["memberId"], "proposer");
    assert_eq!(withdrawn_event["member"]["id"], "proposer");
    assert!(withdrawn_event["recordedAt"].as_str().is_some());
    assert_eq!(withdrawn_event["riskId"], risk_id);
    assert_eq!(withdrawn_event["riskTitle"], risk["title"]);
    assert_eq!(
        withdrawn_event["riskAcceptance"]["proposedBy"]["id"],
        "proposer"
    );
    assert_eq!(
        withdrawn_event["riskAcceptance"]["reasonCode"],
        "RESIDUAL_RISK_WITHIN_APPETITE"
    );
    assert_eq!(withdrawn_event["riskAcceptance"]["reviewOn"], review_on);
    assert_eq!(withdrawn_event["riskAcceptance"]["singleOperator"], false);

    let (status, filtered_kind) = call(
        &app,
        "/api/workspace/activity?kind=risk_acceptance_withdrawn",
        Some(&proposer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered_kind}");
    assert_eq!(filtered_kind["events"].as_array().unwrap().len(), 1);
    assert_eq!(filtered_kind["events"][0]["riskId"], risk_id);

    let (status, searched) = call(
        &app,
        "/api/workspace/activity?q=Risk%20acceptance%20withdrawn",
        Some(&proposer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{searched}");
    assert_eq!(searched["events"].as_array().unwrap().len(), 1);
    assert_eq!(searched["events"][0]["kind"], "risk_acceptance_withdrawn");

    let (export_status, export_bytes) = raw_get(
        &app,
        "/api/workspace/activity/export?format=csv&kind=risk_acceptance_withdrawn",
        &proposer,
    )
    .await;
    assert_eq!(export_status, StatusCode::OK);
    let export_csv = String::from_utf8(export_bytes).unwrap();
    assert!(
        export_csv.contains("risk_acceptance_withdrawn,Risk acceptance withdrawn"),
        "{export_csv}"
    );
    assert!(
        export_csv.contains(&format!(",risk,{risk_id},Risk risk-w1,")),
        "{export_csv}"
    );

    // Exact replay with the same requestId is idempotent and writes no duplicate activity event.
    let (status, replay) = call(
        &app,
        &withdraw_path,
        Some(&proposer),
        Some(json!({
            "workspaceId": workspace, "memberId": "proposer", "requestId": "w-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(
        replay["risk"]["acceptance"]["withdrawal"]["withdrawnAt"],
        withdrawn_at
    );
    let (status, after_replay_activity) = call(
        &app,
        "/api/workspace/activity?kind=risk_acceptance_withdrawn",
        Some(&proposer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_replay_activity}");
    assert_eq!(after_replay_activity["events"].as_array().unwrap().len(), 1);

    // A new requestId on an already-withdrawn proposal returns 409 acceptance_withdrawn.
    assert_eq!(
        call(
            &app,
            &withdraw_path,
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-2"
            })),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "acceptance_withdrawn"})
        )
    );

    // The withdrawn proposal leaves My work immediately.
    assert!(
        work_items(&app, &approver, "risk_acceptance_decision")
            .await
            .is_empty()
    );

    // A withdrawn proposal cannot be decided by an independent approver or by the proposer.
    for (cookie, member_id, kind, single_operator, req_id) in [
        (&approver, "approver", "approved", false, "d-app"),
        (&approver, "approver", "rejected", false, "d-rej"),
        (&proposer, "proposer", "approved", true, "d-solo"),
    ] {
        assert_eq!(
            call(
                &app,
                &decide_path,
                Some(cookie),
                Some(decision(
                    &workspace,
                    member_id,
                    req_id,
                    kind,
                    single_operator,
                )),
            )
            .await,
            (
                StatusCode::CONFLICT,
                json!({"error": "acceptance_withdrawn"})
            ),
            "{member_id} {kind}"
        );
    }

    // After withdrawal, a new acceptance can be proposed on the same revision.
    let (status, reproposed) = call(
        &app,
        &propose_path,
        Some(&proposer),
        Some(proposal(
            &workspace,
            "proposer",
            "prop-2",
            &risk["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reproposed}");
    let second_id = reproposed["risk"]["acceptance"]["id"].as_str().unwrap();
    assert_ne!(second_id, acceptance_id);
    assert_eq!(reproposed["risk"]["acceptance"]["state"], "pending");

    // Even after re-proposing on the same revision, Workspace Activity retains the withdrawal
    // alongside both proposal events for the risk.
    let (status, risk_activity) = call(
        &app,
        &format!("/api/workspace/activity?recordType=risk&recordId={risk_id}"),
        Some(&proposer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{risk_activity}");
    let risk_kinds: Vec<&str> = risk_activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        risk_kinds,
        vec![
            "risk_acceptance_proposed",
            "risk_acceptance_withdrawn",
            "risk_acceptance_proposed",
        ]
    );

    // Reusing the earlier withdraw requestId on a different acceptance returns 409 request_id_reused.
    assert_eq!(
        call(
            &app,
            &format!("{propose_path}/{second_id}/withdraw"),
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-1"
            })),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Once decided, a proposal can no longer be withdrawn: 409 acceptance_already_decided.
    let (status, decided) = call(
        &app,
        &format!("{propose_path}/{second_id}/decision"),
        Some(&approver),
        Some(decision(&workspace, "approver", "d-ok", "approved", false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(
        call(
            &app,
            &format!("{propose_path}/{second_id}/withdraw"),
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-after-decide"
            })),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "acceptance_already_decided"})
        )
    );

    // A lapsed proposal and a superseded proposal also cannot be withdrawn.
    let risk2 = record_risk(
        &app, &proposer, &workspace, "proposer", "risk-w2", "owner", "accept",
    )
    .await;
    let risk2_id = risk2["id"].as_str().unwrap();
    let (status, prop_lapsed) = call(
        &app,
        &format!("{RISKS}/{risk2_id}/acceptances"),
        Some(&proposer),
        Some(proposal(
            &workspace,
            "proposer",
            "prop-lapsed",
            &risk2["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prop_lapsed}");
    let lapsed_id: i64 = prop_lapsed["risk"]["acceptance"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE program_risk_acceptances
         SET review_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(lapsed_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk2_id}/acceptances/{lapsed_id}/withdraw"),
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-lapsed"
            })),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "acceptance_lapsed"}))
    );

    let (status, prop_sup) = call(
        &app,
        &format!("{RISKS}/{risk2_id}/acceptances"),
        Some(&proposer),
        Some(proposal(
            &workspace,
            "proposer",
            "prop-sup",
            &risk2["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prop_sup}");
    let sup_id = prop_sup["risk"]["acceptance"]["id"].as_str().unwrap();
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{risk2_id}/revisions"),
        Some(&proposer),
        Some(json!({
            "workspaceId": workspace, "memberId": "proposer", "requestId": "rev-sup",
            "expectedRevision": 1,
            "title": "Risk w2 rev 2",
            "riskStatement": "Reassessed risk.",
            "ownerMemberId": "owner",
            "likelihood": "low", "impact": "low",
            "treatment": {"strategy": "accept", "rationale": "Reassessed."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk2_id}/acceptances/{sup_id}/withdraw"),
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-sup"
            })),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    // Concurrent withdrawals across two distinct risks with the same requestId map any database
    // unique violation to 409 request_id_reused (never generic 409 conflict).
    let race_a = record_risk(
        &app,
        &proposer,
        &workspace,
        "proposer",
        "risk-race-a",
        "owner",
        "accept",
    )
    .await;
    let race_b = record_risk(
        &app,
        &proposer,
        &workspace,
        "proposer",
        "risk-race-b",
        "owner",
        "accept",
    )
    .await;
    let race_a_id = race_a["id"].as_str().unwrap();
    let race_b_id = race_b["id"].as_str().unwrap();
    let (s_a, prop_a) = call(
        &app,
        &format!("{RISKS}/{race_a_id}/acceptances"),
        Some(&proposer),
        Some(proposal(
            &workspace,
            "proposer",
            "prop-race-a",
            &race_a["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(s_a, StatusCode::CREATED, "{prop_a}");
    let (s_b, prop_b) = call(
        &app,
        &format!("{RISKS}/{race_b_id}/acceptances"),
        Some(&proposer),
        Some(proposal(
            &workspace,
            "proposer",
            "prop-race-b",
            &race_b["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(s_b, StatusCode::CREATED, "{prop_b}");
    let acc_a = prop_a["risk"]["acceptance"]["id"].as_str().unwrap();
    let acc_b = prop_b["risk"]["acceptance"]["id"].as_str().unwrap();
    let withdraw_a = format!("{RISKS}/{race_a_id}/acceptances/{acc_a}/withdraw");
    let withdraw_b = format!("{RISKS}/{race_b_id}/acceptances/{acc_b}/withdraw");
    let (res_a, res_b) = tokio::join!(
        call(
            &app,
            &withdraw_a,
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-race-shared"
            })),
        ),
        call(
            &app,
            &withdraw_b,
            Some(&proposer),
            Some(json!({
                "workspaceId": workspace, "memberId": "proposer", "requestId": "w-race-shared"
            })),
        )
    );
    let statuses = [res_a.0, res_b.0];
    assert!(
        statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::CONFLICT),
        "expected one 200 and one 409, got: {res_a:?} / {res_b:?}"
    );
    let conflict_body = if res_a.0 == StatusCode::CONFLICT {
        res_a.1
    } else {
        res_b.1
    };
    assert_eq!(conflict_body, json!({"error": "request_id_reused"}));
}

/// Recording owner sign-off together with a risk acceptance proposal executes inside a single
/// transaction: if the proposal step fails for any reason, no owner sign-off row is left behind;
/// when both succeed, both separate audit rows are recorded and exact replays are idempotent.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn combined_owner_sign_off_and_proposal_is_atomic_and_replays_idempotently() {
    let pool = database().await;
    let app = signed_app(&pool);
    let today = db_today_utc(&pool).await;
    let workspace = access::random_token().unwrap();

    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let other_manager = sign_in(&pool, &app, &workspace, "other-mgr", Role::Operator).await;

    let risk = record_risk(
        &app,
        &owner,
        &workspace,
        "owner",
        "risk-atomic-1",
        "owner",
        "accept",
    )
    .await;
    let risk_id = risk["id"].as_str().unwrap();
    let risk_id_num: i64 = risk_id.parse().unwrap();
    let propose_path = format!("{RISKS}/{risk_id}/acceptances");
    let review_on = plus_days(today, 90);

    let owner_sign_off_count = |rid: i64| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM program_risk_owner_acceptances
                 WHERE workspace_id = $1 AND risk_id = $2",
            )
            .bind(&workspace)
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let proposal_count = |rid: i64| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM program_risk_acceptances
                 WHERE workspace_id = $1 AND risk_id = $2",
            )
            .bind(&workspace)
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // 1. A non-owner manager asking for includeOwnerSignOff gets 403 not_risk_owner; neither row
    //    is written.
    let mut non_owner_body = proposal(
        &workspace,
        "other-mgr",
        "comb-non-owner",
        &risk["revision"],
        &review_on,
    );
    non_owner_body["includeOwnerSignOff"] = json!(true);
    assert_eq!(
        call(
            &app,
            &propose_path,
            Some(&other_manager),
            Some(non_owner_body)
        )
        .await,
        (StatusCode::FORBIDDEN, json!({"error": "not_risk_owner"}))
    );
    assert_eq!(owner_sign_off_count(risk_id_num).await, 0);
    assert_eq!(proposal_count(risk_id_num).await, 0);

    // 2. When the proposal step fails with 400 invalid_review_date, NO owner sign-off is left behind.
    let mut bad_date = proposal(
        &workspace,
        "owner",
        "comb-bad-date",
        &risk["revision"],
        &today.to_string(),
    );
    bad_date["includeOwnerSignOff"] = json!(true);
    assert_eq!(
        call(&app, &propose_path, Some(&owner), Some(bad_date)).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_review_date"})
        )
    );
    assert_eq!(owner_sign_off_count(risk_id_num).await, 0);
    assert_eq!(proposal_count(risk_id_num).await, 0);

    // 3. When the proposal step fails with 409 revision_changed, NO owner sign-off is left behind.
    let mut stale_rev = proposal(
        &workspace,
        "owner",
        "comb-stale-rev",
        &json!(99),
        &review_on,
    );
    stale_rev["includeOwnerSignOff"] = json!(true);
    assert_eq!(
        call(&app, &propose_path, Some(&owner), Some(stale_rev)).await,
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );
    assert_eq!(owner_sign_off_count(risk_id_num).await, 0);
    assert_eq!(proposal_count(risk_id_num).await, 0);

    // 4. When a pending proposal already exists on the risk (proposed by another manager) and the
    //    owner attempts a combined sign-off + proposal, 409 acceptance_pending leaves NO owner
    //    sign-off behind.
    let risk_pending = record_risk(
        &app,
        &owner,
        &workspace,
        "owner",
        "risk-atomic-pending",
        "owner",
        "accept",
    )
    .await;
    let risk_pending_id = risk_pending["id"].as_str().unwrap();
    let risk_pending_num: i64 = risk_pending_id.parse().unwrap();
    let (s, _) = call(
        &app,
        &format!("{RISKS}/{risk_pending_id}/acceptances"),
        Some(&other_manager),
        Some(proposal(
            &workspace,
            "other-mgr",
            "other-prop-1",
            &risk_pending["revision"],
            &review_on,
        )),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut conflict_pending = proposal(
        &workspace,
        "owner",
        "comb-pending",
        &risk_pending["revision"],
        &review_on,
    );
    conflict_pending["includeOwnerSignOff"] = json!(true);
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_pending_id}/acceptances"),
            Some(&owner),
            Some(conflict_pending),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "acceptance_pending"}))
    );
    assert_eq!(owner_sign_off_count(risk_pending_num).await, 0);
    assert_eq!(proposal_count(risk_pending_num).await, 1);

    // 5. Happy path: combined request commits both separate audit rows in one transaction and
    //    returns both ownerAcceptance and acceptance.
    let mut combined = proposal(
        &workspace,
        "owner",
        "comb-ok",
        &risk["revision"],
        &review_on,
    );
    combined["includeOwnerSignOff"] = json!(true);
    let (status, created) = call(&app, &propose_path, Some(&owner), Some(combined.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["risk"]["ownerAcceptance"]["riskRevision"], 1);
    assert_eq!(
        created["risk"]["ownerAcceptance"]["acceptedByMemberId"],
        "owner"
    );
    assert_eq!(created["risk"]["acceptance"]["state"], "pending");
    assert_eq!(created["risk"]["acceptance"]["proposedByMemberId"], "owner");
    let accepted_at = created["risk"]["ownerAcceptance"]["acceptedAt"]
        .as_str()
        .unwrap()
        .to_owned();
    let proposed_at = created["risk"]["acceptance"]["proposedAt"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(owner_sign_off_count(risk_id_num).await, 1);
    assert_eq!(proposal_count(risk_id_num).await, 1);

    // 6. Exact replay with includeOwnerSignOff=true returns 200 OK with unchanged timestamps.
    let (status, replayed) = call(&app, &propose_path, Some(&owner), Some(combined)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(
        replayed["risk"]["ownerAcceptance"]["acceptedAt"],
        accepted_at
    );
    assert_eq!(replayed["risk"]["acceptance"]["proposedAt"], proposed_at);
    assert_eq!(owner_sign_off_count(risk_id_num).await, 1);
    assert_eq!(proposal_count(risk_id_num).await, 1);

    // 7. Replaying the same requestId with includeOwnerSignOff omitted/false returns
    //    409 request_id_reused.
    assert_eq!(
        call(
            &app,
            &propose_path,
            Some(&owner),
            Some(proposal(
                &workspace,
                "owner",
                "comb-ok",
                &risk["revision"],
                &review_on,
            )),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // 8. If owner sign-off was already recorded standalone, a combined request returns
    //    409 already_accepted and leaves no proposal behind.
    let risk_signed = record_risk(
        &app,
        &owner,
        &workspace,
        "owner",
        "risk-atomic-signed",
        "owner",
        "accept",
    )
    .await;
    let risk_signed_id = risk_signed["id"].as_str().unwrap();
    let risk_signed_num: i64 = risk_signed_id.parse().unwrap();
    let (s, _) = call(
        &app,
        &format!("{RISKS}/{risk_signed_id}/owner-acceptance"),
        Some(&owner),
        Some(json!({
            "workspaceId": workspace, "memberId": "owner",
            "requestId": "standalone-owner-1", "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut already_body = proposal(
        &workspace,
        "owner",
        "comb-already",
        &risk_signed["revision"],
        &review_on,
    );
    already_body["includeOwnerSignOff"] = json!(true);
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_signed_id}/acceptances"),
            Some(&owner),
            Some(already_body),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "already_accepted"}))
    );
    assert_eq!(owner_sign_off_count(risk_signed_num).await, 1);
    assert_eq!(proposal_count(risk_signed_num).await, 0);

    // 9. Reusing a standalone owner-acceptance requestId on another risk's combined proposal fails
    //    with 409 request_id_reused and writes neither row on the second risk.
    let risk_reuse = record_risk(
        &app,
        &owner,
        &workspace,
        "owner",
        "risk-atomic-reuse",
        "owner",
        "accept",
    )
    .await;
    let risk_reuse_id = risk_reuse["id"].as_str().unwrap();
    let risk_reuse_num: i64 = risk_reuse_id.parse().unwrap();
    let mut reuse_body = proposal(
        &workspace,
        "owner",
        "standalone-owner-1",
        &risk_reuse["revision"],
        &review_on,
    );
    reuse_body["includeOwnerSignOff"] = json!(true);
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_reuse_id}/acceptances"),
            Some(&owner),
            Some(reuse_body),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
    assert_eq!(owner_sign_off_count(risk_reuse_num).await, 0);
    assert_eq!(proposal_count(risk_reuse_num).await, 0);
}
