use std::num::NonZeroU64;

use chrono::{Duration, Utc};

use super::*;
use crate::{
    github_approval::Outcome,
    github_store,
    github_transport::{Capture, Repository},
};

async fn login(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    sign_in(
        app,
        crate::members::codes::issue_code(pool, workspace, member, role, check)
            .await
            .unwrap(),
    )
    .await
}

async fn failed_check(pool: &PgPool, workspace: &str, number: u64, example: bool) -> String {
    if example {
        failed_change_check(pool, workspace, number, None)
    } else {
        failed_change_check(
            pool,
            workspace,
            number,
            Some((("fixture", "approval"), NonZeroU64::new(61))),
        )
    }
    .await
}

/// Records a failed GitHub change check of pull request `number` and returns its ID: in
/// `repository`, a slug with GitHub's repository ID (none for a capture made before the ID was
/// recorded), or in the labeled example's repository when `None`.
async fn failed_change_check(
    pool: &PgPool,
    workspace: &str,
    number: u64,
    repository: Option<((&str, &str), Option<NonZeroU64>)>,
) -> String {
    let snapshot = serde_json::from_value(json!({"authorId":1,"mergedAt":"2026-01-08T12:00:00Z",
        "headSha":"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd","reviewsComplete":true,
        "dismissalHistoryComplete":true,"reviews":[],"dismissals":[]}))
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let number = NonZeroU64::new(number).unwrap();
    let captured = match repository {
        None => github_store::store_example(&mut tx, None, workspace, number, snapshot).await,
        Some(((owner, name), id)) => {
            github_store::store_capture(
                &mut tx,
                None,
                workspace,
                &Repository { owner, name },
                number,
                Capture {
                    repository_id: id,
                    snapshot,
                    review_failure: None,
                    dismissal_failure: None,
                },
            )
            .await
        }
    }
    .unwrap();
    assert_eq!(captured.outcome, Outcome::Failed);
    tx.commit().await.unwrap();
    captured.check_id
}

async fn digest(app: &Router, operator: &str, check_id: &str) -> String {
    let (status, review) = call(
        app,
        &format!("/api/checks/{check_id}/review"),
        operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    assert_eq!(review["evidence"]["status"], "failed");
    review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_exceptions_retain_failed_receipts_and_require_an_independent_active_grant() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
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
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let owner = login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let foreign = login(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let check = failed_check(&pool, &workspace, 1, false).await;
    let check_digest = digest(&app, &operator, &check).await;
    let reviewer = login(
        &app,
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some(&check),
    )
    .await;
    let ungranted = login(&app, &pool, &workspace, "ungranted", Role::Reviewer, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let route = format!("/api/checks/{check}/exceptions");
    let read = format!("{route}?evidenceRevisionDigest={check_digest}");
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let (_, initial) = call(&app, &read, &operator, None).await;
    assert_eq!(initial["eligible"], true);
    assert!(initial["exception"].is_null());
    assert_eq!(call(&app, &read, &ungranted, None).await, hidden);
    assert_eq!(call(&app, &read, &foreign, None).await, hidden);
    let expires = (Utc::now() + Duration::days(1)).to_rfc3339();
    let proposal = json!({"workspaceId":workspace,"memberId":"operator","requestId":"proposal",
        "evidenceRevisionDigest":check_digest,"ownerMemberId":"owner",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
        "reason":"  Document the temporary release exception. ","expiresAt":expires});
    assert_eq!(
        call(&app, &route, &owner, Some(proposal.clone())).await,
        (StatusCode::FORBIDDEN, json!({"error":"session_changed"}))
    );
    let mut wrong_role = proposal.clone();
    wrong_role["memberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &route, &reviewer, Some(wrong_role)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let mut invalid_owner = proposal.clone();
    invalid_owner["ownerMemberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &route, &operator, Some(invalid_owner)).await,
        hidden
    );
    let mut elapsed = proposal.clone();
    elapsed["expiresAt"] = json!("2020-01-01T00:00:00Z");
    assert_eq!(
        call(&app, &route, &operator, Some(elapsed)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_expiry"}))
    );
    let mut canonical = proposal.clone();
    canonical["reason"] = json!("Document the temporary release exception.");
    let (left, right) = tokio::join!(
        call(&app, &route, &operator, Some(proposal.clone())),
        call(&app, &route, &operator, Some(canonical.clone()))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let original = &left.1["exception"];
    assert_eq!(original["state"], "pending");
    assert!(original.get("compensatingControl").is_none());
    assert_eq!(original["ownerMemberId"], "owner");
    assert_eq!(original["proposedByMemberId"], "operator");
    assert_eq!(original["reason"], canonical["reason"]);
    let id = original["id"].as_str().unwrap();
    let decision_path = format!("{route}/{id}/decision");
    let approval = json!({"workspaceId":workspace,"memberId":"approver","requestId":"decision",
        "evidenceRevisionDigest":check_digest,"decision":"approved","reason":"  Recorded temporary acceptance. "});
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    // The external reviewer reads the exception but never decides it, granted the check or not.
    for auditor in [&ungranted, &reviewer] {
        assert_eq!(
            call(&app, &decision_path, auditor, Some(approval.clone())).await,
            wrong_role
        );
    }
    assert_eq!(
        call(&app, &decision_path, &foreign, Some(approval.clone())).await,
        hidden
    );
    for (member, session, refusal) in [
        ("operator", &operator, "approver_is_proposer"),
        ("owner", &owner, "approver_is_exception_owner"),
    ] {
        let mut same_person = approval.clone();
        same_person["memberId"] = json!(member);
        assert_eq!(
            call(&app, &decision_path, session, Some(same_person)).await,
            (StatusCode::FORBIDDEN, json!({ "error": refusal }))
        );
    }
    let mut normalized = approval.clone();
    normalized["reason"] = json!("Recorded temporary acceptance.");
    let (first, replay) = tokio::join!(
        call(&app, &decision_path, &approver, Some(approval.clone())),
        call(&app, &decision_path, &approver, Some(normalized))
    );
    assert_eq!(first, replay);
    assert_eq!(first.0, StatusCode::OK, "{first:?}");
    assert_eq!(first.1["exception"]["state"], "approved");
    assert_eq!(
        first.1["exception"]["decision"]["decidedByMemberId"],
        "approver"
    );
    assert_eq!(first.1["exception"]["decision"]["decidedAs"], "operator");
    assert_eq!(first.1["exception"]["decision"]["singleOperator"], false);
    let mut changed = approval.clone();
    changed["decision"] = json!("rejected");
    assert_eq!(
        call(&app, &decision_path, &approver, Some(changed.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    changed["requestId"] = json!("other-decision");
    assert_eq!(
        call(&app, &decision_path, &approver, Some(changed)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"exception_already_decided"})
        )
    );

    sqlx::query("UPDATE check_exception_proposals SET proposed_at=statement_timestamp()-interval '1 day',expires_at=statement_timestamp() WHERE workspace_id=$1 AND check_id=$2")
        .bind(&workspace).bind(&check).execute(&pool).await.unwrap();
    let (_, expired) = call(&app, &read, &operator, None).await;
    assert_eq!(expired["exception"]["state"], "expired");
    assert_eq!(
        crate::people::without_status(&expired["exception"]["decision"]),
        crate::people::without_status(&first.1["exception"]["decision"])
    );
    sqlx::query(
        "UPDATE checks SET description='Later local metadata' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&check)
    .execute(&pool)
    .await
    .unwrap();
    assert_ne!(digest(&app, &operator, &check).await, check_digest);
    let mut stale = proposal;
    stale["requestId"] = json!("stale-proposal");
    assert_eq!(
        call(&app, &route, &operator, Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (status, archive) = call(&app, &decision_path, &approver, Some(approval.clone())).await;
    assert_eq!(status, StatusCode::OK, "{archive}");
    assert_eq!(archive["eligible"], false);
    assert_eq!(archive["exception"]["state"], "expired");
    let receipt = format!("/api/checks/{check}/review/revisions/{check_digest}");
    // The exception receipt is sealed even though the independent review history is unchanged.
    let pinned: Value=sqlx::query_scalar("SELECT evidence FROM review_evidence_receipts WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3")
        .bind(&workspace).bind(&check).bind(&check_digest).fetch_one(&pool).await.unwrap();
    assert_eq!(pinned["status"], "failed");
    assert_ne!(pinned["description"], "Later local metadata");
    let (status, retained) = call(&app, &receipt, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{retained}");
    assert_eq!(retained["evidence"], pinned);
    assert_eq!(call(&app, &receipt, &foreign, None).await, hidden);
    crate::members::codes::revoke(&pool, &workspace, "approver")
        .await
        .unwrap();
    assert_eq!(
        call(&app, &decision_path, &approver, Some(approval)).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let counts: (i64,i64,i64)=sqlx::query_as(
        "SELECT (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='check_exception_proposed'),
                (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='check_exception_approved'),
                (SELECT count(*) FROM review_dispositions WHERE workspace_id=$1)"
    ).bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (1, 1, 0));

    let pending_check = failed_check(&pool, &workspace, 3, false).await;
    let pending_digest = digest(&app, &operator, &pending_check).await;
    let pending_route = format!("/api/checks/{pending_check}/exceptions");
    let reviewer = login(
        &app,
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some(&pending_check),
    )
    .await;
    let mut pending = canonical.clone();
    pending["evidenceRevisionDigest"] = json!(pending_digest);
    let (status, pending) = call(&app, &pending_route, &operator, Some(pending)).await;
    assert_eq!(status, StatusCode::CREATED, "{pending}");
    let pending_id = pending["exception"]["id"].as_str().unwrap();
    sqlx::query("UPDATE check_exception_proposals SET proposed_at=statement_timestamp()-interval '1 day',expires_at=statement_timestamp() WHERE workspace_id=$1 AND check_id=$2")
        .bind(&workspace).bind(&pending_check).execute(&pool).await.unwrap();
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let expired_decision = json!({"workspaceId":workspace,"memberId":"approver","requestId":"expired-decision",
        "evidenceRevisionDigest":pending_digest,"decision":"rejected","reason":"The proposal expired."});
    assert_eq!(
        call(
            &app,
            &format!("{pending_route}/{pending_id}/decision"),
            &approver,
            Some(expired_decision)
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"exception_expired"}))
    );
    let (_, lapsed_pending) = call(
        &app,
        &format!("{pending_route}?evidenceRevisionDigest={pending_digest}"),
        &reviewer,
        None,
    )
    .await;
    // Nobody decided it before its date, so it never took effect: it lapsed, it did not expire.
    assert_eq!(lapsed_pending["exception"]["state"], "lapsed");
    assert!(lapsed_pending["exception"]["decision"].is_null());

    let example = failed_check(&pool, &workspace, 2, true).await;
    let example_digest = digest(&app, &operator, &example).await;
    let route = format!("/api/checks/{example}/exceptions");
    let (_, synthetic) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={example_digest}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(synthetic["eligible"], false);
    canonical["evidenceRevisionDigest"] = json!(example_digest);
    assert_eq!(
        call(&app, &route, &operator, Some(canonical)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"exception_not_eligible"})
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_EXAMPLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bundled_failed_example_requires_explicit_example_mode_for_exception_actions() {
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_EXAMPLE_TEST_DATABASE_URL")
            .await;
    crate::approval_example::seed(&pool, None).await.unwrap();
    let workspace = crate::access::WORKSPACE;
    let mut state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let default_app = crate::app(state.clone(), Path::new("unused"));
    let operator = login(
        &default_app,
        &pool,
        workspace,
        "example-operator",
        Role::Operator,
        None,
    )
    .await;
    let (_, list) = call(
        &default_app,
        "/api/check-summaries?limit=100",
        &operator,
        None,
    )
    .await;
    let failed = list["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["status"] == "failed")
        .unwrap();
    let id = failed["id"].as_str().unwrap();
    let digest = digest(&default_app, &operator, id).await;
    let route = format!("/api/checks/{id}/exceptions");
    let read = format!("{route}?evidenceRevisionDigest={digest}");
    let input = json!({"workspaceId":workspace,"memberId":"example-operator","requestId":"example-exception",
        "evidenceRevisionDigest":digest,"ownerMemberId":"example-operator",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Exercise the labeled example only.",
        "expiresAt":(Utc::now()+Duration::days(1)).to_rfc3339()});
    let (_, disabled) = call(&default_app, &read, &operator, None).await;
    assert_eq!(disabled["eligible"], false);
    assert_eq!(
        call(&default_app, &route, &operator, Some(input.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"exception_not_eligible"})
        )
    );
    state.access.approval_example = true;
    let example_app = crate::app(state, Path::new("unused"));
    let (status, pending) = call(&example_app, &route, &operator, Some(input)).await;
    assert_eq!(status, StatusCode::CREATED, "{pending}");
    assert_eq!(pending["eligible"], true);
    assert_eq!(pending["exception"]["state"], "pending");
    let (_, denied) = call(&default_app, &read, &operator, None).await;
    assert_eq!(denied["eligible"], false);
    // Without example mode no decision can be made on it, and nothing else about it changes.
    let mut undecidable = pending["exception"].clone();
    undecidable["state"] = json!("undecidable");
    assert_eq!(denied["exception"], undecidable);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn proposer_withdraws_pending_exception_records_activity_and_can_propose_again() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let mut state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    state.access.approval_example = true;
    let app = crate::app(state, Path::new("unused"));
    let proposer = login(&app, &pool, &workspace, "proposer", Role::Operator, None).await;
    let other_op = login(&app, &pool, &workspace, "other-op", Role::Operator, None).await;
    let reviewer = login(&app, &pool, &workspace, "reviewer", Role::Reviewer, None).await;
    let foreign = login(
        &app,
        &pool,
        &other_workspace,
        "foreign-op",
        Role::Operator,
        None,
    )
    .await;

    let failed = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C03northwind",
        Utc::now() - Duration::hours(1),
        &[false],
        None,
    )
    .await;
    let digest = digest(&app, &proposer, &failed).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, proposed) = call(
        &app,
        &route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "withdraw-prop-1",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "proposer",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Initial proposal with wrong expiry.",
            "expiresAt": expires,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let ex_id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let withdraw_route = format!("{route}/{ex_id}/withdraw");

    // Non-proposer operator gets 403 not_exception_proposer; reviewer gets 403 role_not_allowed; foreign workspace gets 404.
    let (status, refused) = call(
        &app,
        &withdraw_route,
        &other_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "other-op",
            "requestId": "withdraw-other",
            "evidenceRevisionDigest": digest,
        })),
    )
    .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_exception_proposer"))
    );

    let (status, rev_refused) = call(
        &app,
        &withdraw_route,
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "reviewer",
            "requestId": "withdraw-rev",
            "evidenceRevisionDigest": digest,
        })),
    )
    .await;
    assert_eq!(
        (status, rev_refused["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("role_not_allowed"))
    );

    let (status, foreign_refused) = call(
        &app,
        &withdraw_route,
        &foreign,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign-op",
            "requestId": "withdraw-foreign",
            "evidenceRevisionDigest": digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign_refused}");

    // Proposer withdraws cleanly.
    let withdraw_body = json!({
        "workspaceId": workspace,
        "memberId": "proposer",
        "requestId": "withdraw-ok-1",
        "evidenceRevisionDigest": digest,
    });
    let (status, withdrawn) = call(
        &app,
        &withdraw_route,
        &proposer,
        Some(withdraw_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["exception"]["state"], "withdrawn");
    assert_eq!(
        withdrawn["exception"]["withdrawal"]["withdrawnByMemberId"],
        "proposer"
    );

    // Exact retry replays 200; a fresh requestId returns 409 exception_withdrawn.
    let (status, replay) = call(&app, &withdraw_route, &proposer, Some(withdraw_body)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["exception"]["state"], "withdrawn");

    let (status, again) = call(
        &app,
        &withdraw_route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "withdraw-again",
            "evidenceRevisionDigest": digest,
        })),
    )
    .await;
    assert_eq!(
        (status, again["error"].as_str()),
        (StatusCode::CONFLICT, Some("exception_withdrawn"))
    );

    // Deciding a withdrawn proposal is refused with 409 exception_withdrawn.
    let (status, decide_err) = call(
        &app,
        &format!("{route}/{ex_id}/decision"),
        &other_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "other-op",
            "requestId": "decide-after-withdraw",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Too late.",
        })),
    )
    .await;
    assert_eq!(
        (status, decide_err["error"].as_str()),
        (StatusCode::CONFLICT, Some("exception_withdrawn"))
    );

    // Workspace activity records check_exception_withdrawn with plain label.
    let event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND check_id = $2 AND kind = 'check_exception_withdrawn' AND audit_item_id = $3",
    )
    .bind(&workspace)
    .bind(&failed)
    .bind(&ex_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(event_count, 1);

    // Exception readiness counts it as closed/withdrawn, not open/pending.
    let (status, readiness) = call(
        &app,
        "/api/workspace/readiness/exceptions?scope=closed",
        &proposer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    assert_eq!(readiness["counts"]["pending"], 0);
    assert_eq!(readiness["counts"]["withdrawn"], 1);

    // Proposer can submit a fresh proposal on the same evidence revision after withdrawing.
    let (status, second) = call(
        &app,
        &route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "withdraw-prop-2",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "other-op",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Corrected proposal with independent owner.",
            "expiresAt": expires,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["exception"]["state"], "pending");
    assert_ne!(second["exception"]["id"], proposed["exception"]["id"]);

    // Reading the check keeps the withdrawn proposal in earlier history.
    let (status, read) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={digest}"),
        &proposer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["exception"]["id"], second["exception"]["id"]);
    assert_eq!(read["earlier"][0]["id"], ex_id);
    assert_eq!(read["earlier"][0]["state"], "withdrawn");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn withdrawing_renewal_keeps_earlier_approved_exception_on_same_revision_and_allows_re_renewal()
 {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let mut state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    state.access.approval_example = true;
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let proposer = login(&app, &pool, &workspace, "proposer", Role::Operator, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let failed = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C03northwind",
        Utc::now() - Duration::hours(1),
        &[false],
        None,
    )
    .await;
    let auditor = login(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some(&failed),
    )
    .await;
    let digest = digest(&app, &proposer, &failed).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let expires_first = (Utc::now() + Duration::days(15)).to_rfc3339();
    let expires_renewal = (Utc::now() + Duration::days(30)).to_rfc3339();

    // 1. Propose and approve exception #1 on (failed, digest).
    let (status, first) = call(
        &app,
        &route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "ren-withdraw-prop-1",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "proposer",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Initial active exception.",
            "expiresAt": expires_first,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = first["exception"]["id"].as_str().unwrap().to_owned();
    let (status, approved) = call(
        &app,
        &format!("{route}/{first_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "ren-withdraw-approve-1",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Approved for remediation window.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["exception"]["state"], "approved");

    // 2. Propose renewal #2 on the same revision, then withdraw #2.
    let (status, renewal) = call(
        &app,
        &route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "ren-withdraw-prop-2",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "proposer",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Draft renewal with wrong date.",
            "expiresAt": expires_renewal,
            "renewsExceptionId": first_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{renewal}");
    let renewal_id = renewal["exception"]["id"].as_str().unwrap().to_owned();
    let (status, withdrawn) = call(
        &app,
        &format!("{route}/{renewal_id}/withdraw"),
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "ren-withdraw-2",
            "evidenceRevisionDigest": digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["exception"]["id"], renewal_id);
    assert_eq!(withdrawn["exception"]["state"], "withdrawn");

    // 3. Evidence read keeps approved #1 as the revision's active exception (not withdrawn #2).
    let (status, read) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={digest}"),
        &proposer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["exception"]["id"], first_id);
    assert_eq!(read["exception"]["state"], "approved");

    // 4. Audit engagement check read and signed handoff export both return approved #1.
    let binding = json!({"workspaceId": workspace, "memberId": "proposer"});
    let period_from = (Utc::now() - Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    let period_until = (Utc::now() + Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    let (status, engagement) = call(
        &app,
        "/api/audit-engagements",
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "ren-withdraw-eng",
            "title": "Renewal withdrawal audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [{"kind": "check", "checkId": failed, "evidenceRevisionDigest": digest}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement_id = engagement["id"].as_str().unwrap();
    let (status, released) = call(
        &app,
        &format!("/api/audit-engagements/{engagement_id}/release"),
        &proposer,
        Some(binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    let (status, audit_check) = call(
        &app,
        &format!("/api/audit-engagements/{engagement_id}/checks/{failed}/revisions/{digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{audit_check}");
    assert_eq!(audit_check["exception"]["id"], first_id);
    assert_eq!(audit_check["exception"]["state"], "approved");

    let exported = send(
        &app,
        &format!("/api/audit-engagements/{engagement_id}/export"),
        Some(&auditor),
        ORIGIN,
        Some(json!({"workspaceId": workspace, "memberId": "auditor"})),
    )
    .await;
    assert_eq!(exported.status(), StatusCode::OK);
    let bytes = to_bytes(exported.into_body(), 1024 * 1024).await.unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    assert_eq!(handoff["checks"][0]["exception"]["id"], json!(first_id));
    assert_eq!(
        handoff["checks"][0]["exception"]["state"],
        json!("approved")
    );

    // 5. Proposing without renewsExceptionId returns 409 exception_already_exists (not DB 500).
    let (status, dup) = call(
        &app,
        &route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "ren-withdraw-dup-first",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "proposer",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Missing renewal link.",
            "expiresAt": expires_renewal,
        })),
    )
    .await;
    assert_eq!(
        (status, dup["error"].as_str()),
        (StatusCode::CONFLICT, Some("exception_already_exists"))
    );

    // 6. Re-proposing a renewal of #1 right after withdrawing #2 succeeds cleanly.
    let (status, renewed_again) = call(
        &app,
        &route,
        &proposer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "proposer",
            "requestId": "ren-withdraw-prop-3",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "proposer",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Corrected renewal proposal.",
            "expiresAt": expires_renewal,
            "renewsExceptionId": first_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{renewed_again}");
    assert_eq!(renewed_again["exception"]["state"], "pending");
    assert_eq!(renewed_again["exception"]["renewsExceptionId"], first_id);
}

mod compensating_control;
mod internal_approval;
mod readiness;
