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
