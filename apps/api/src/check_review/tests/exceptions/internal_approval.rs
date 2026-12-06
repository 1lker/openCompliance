use std::borrow::Cow;

use super::*;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

async fn migrated() -> PgPool {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

/// The workspace activity event that records the decision of `exception`.
async fn decision_event(app: &Router, operator: &str, exception: &str) -> Value {
    let (status, activity) = call(app, "/api/workspace/activity", operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| {
            event["kind"] == "check_exception_approved" && event["auditItemId"] == exception
        })
        .cloned()
        .unwrap_or_else(|| panic!("no decision event for {exception}: {activity}"))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_independent_internal_approver_decides_and_the_auditor_reads_the_decision() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let owner = login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let controller = login(&app, &pool, &workspace, "controller", Role::Operator, None).await;
    let contributor = login(&app, &pool, &workspace, "contributor", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner','contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'contributor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let foreign = login(
        &app,
        &pool,
        &foreign_workspace,
        "approver",
        Role::Operator,
        None,
    )
    .await;
    let check = failed_check(&pool, &workspace, 7, false).await;
    let check_digest = digest(&app, &operator, &check).await;
    let auditor = login(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some(&check),
    )
    .await;

    // A control the controller owns takes this check as evidence.
    let (status, control) = call(
        &app,
        "/api/controls",
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"evidence-control",
            "title":"Release approval","objective":"Approve releases.","scope":"Production",
            "ownerMemberId":"controller","applicability":"applicable","nextReviewOn":"2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let (status, linked) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","expectedRevision":1,
            "checkId":check,"evidenceRevisionDigest":check_digest}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    let route = format!("/api/checks/{check}/exceptions");
    let read = format!("{route}?evidenceRevisionDigest={check_digest}");
    let expires = (Utc::now() + Duration::days(20)).to_rfc3339();
    let (status, proposed) = call(
        &app,
        &route,
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"proposal",
            "evidenceRevisionDigest":check_digest,"ownerMemberId":"owner",
            "reason":"Release while the second approver is on leave.","expiresAt":expires
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let decision = format!("{route}/{id}/decision");
    let body = |member: &str, request: &str| {
        json!({"workspaceId":workspace,"memberId":member,"requestId":request,
            "evidenceRevisionDigest":check_digest,"decision":"approved",
            "reason":"Second approval resumes on return."})
    };
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));

    // The auditor, and an internal member whose presets do not grant approval, are refused before
    // the decision is read.
    assert_eq!(
        call(&app, &decision, &auditor, Some(body("auditor", "a"))).await,
        wrong_role
    );
    assert_eq!(
        call(
            &app,
            &decision,
            &contributor,
            Some(body("contributor", "c"))
        )
        .await,
        wrong_role
    );
    // Another workspace's approver reads it as missing.
    let mut foreign_body = body("approver", "f");
    foreign_body["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &decision, &foreign, Some(foreign_body)).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    // The proposer, the exception owner and the owner of the control the check is evidence for
    // are each told why they are refused.
    for (member, session, refusal) in [
        ("operator", &operator, "approver_is_proposer"),
        ("owner", &owner, "approver_is_exception_owner"),
        ("controller", &controller, "approver_owns_control"),
    ] {
        assert_eq!(
            call(&app, &decision, session, Some(body(member, "self"))).await,
            (StatusCode::FORBIDDEN, json!({ "error": refusal })),
            "{member}"
        );
    }
    // An independent approver cannot claim the single-operator mark.
    let mut marked = body("approver", "marked");
    marked["singleOperator"] = json!(true);
    assert_eq!(
        call(&app, &decision, &approver, Some(marked)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    // A decision on a revision the check has moved past is refused.
    let mut stale = body("approver", "stale");
    stale["evidenceRevisionDigest"] = json!(format!("sha256:{}", "1".repeat(64)));
    assert_eq!(
        call(&app, &decision, &approver, Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (status, decided) = call(&app, &decision, &approver, Some(body("approver", "ok"))).await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let recorded = &decided["exception"]["decision"];
    assert_eq!(recorded["decidedByMemberId"], "approver");
    assert_eq!(recorded["decidedAs"], "operator");
    assert_eq!(recorded["singleOperator"], false);

    // The auditor reads the proposer, the approver, the reason and the expiry, and cannot change
    // the decision.
    let (status, seen) = call(&app, &read, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    let exception = &seen["exception"];
    assert_eq!(exception["state"], "approved");
    assert_eq!(exception["proposedBy"]["id"], "operator");
    assert_eq!(exception["decision"]["decidedBy"]["id"], "approver");
    assert_eq!(
        exception["decision"]["reason"],
        "Second approval resumes on return."
    );
    assert_eq!(exception["expiresAt"], proposed["exception"]["expiresAt"]);
    let mut rejection = body("auditor", "reject");
    rejection["decision"] = json!("rejected");
    assert_eq!(
        call(&app, &decision, &auditor, Some(rejection)).await,
        wrong_role
    );

    // The activity log names the approver, the proposer and the rule that allowed the decision.
    let event = decision_event(&app, &operator, &id).await;
    assert_eq!(event["memberId"], "approver");
    assert_eq!(event["checkId"], json!(check));
    assert_eq!(event["exceptionDecision"]["proposedBy"]["id"], "operator");
    assert_eq!(event["exceptionDecision"]["decidedAs"], "operator");
    assert_eq!(event["exceptionDecision"]["singleOperator"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_single_operator_approves_their_own_exception_only_with_the_mark_and_keeps_it() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let check = failed_check(&pool, &workspace, 8, false).await;
    let check_digest = digest(&app, &operator, &check).await;
    let auditor = login(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some(&check),
    )
    .await;
    let route = format!("/api/checks/{check}/exceptions");
    let (status, proposed) = call(
        &app,
        &route,
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"proposal",
            "evidenceRevisionDigest":check_digest,"ownerMemberId":"operator",
            "reason":"The only operator releases alone this month.",
            "expiresAt":(Utc::now() + Duration::days(10)).to_rfc3339()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let decision = format!("{route}/{id}/decision");
    let body = |decision: &str, single: bool| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":"own",
            "evidenceRevisionDigest":check_digest,"decision":decision,
            "reason":"No second operator in this workspace.","singleOperator":single})
    };
    assert_eq!(
        call(&app, &decision, &operator, Some(body("approved", false))).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"approver_is_proposer"})
        )
    );
    // The mark belongs to an approval only.
    assert_eq!(
        call(&app, &decision, &operator, Some(body("rejected", true))).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    let (status, approved) = call(&app, &decision, &operator, Some(body("approved", true))).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["exception"]["state"], "approved");
    assert_eq!(approved["exception"]["decision"]["singleOperator"], true);
    assert_eq!(approved["exception"]["decision"]["decidedAs"], "operator");
    // A retry of the same request answers the same decision.
    assert_eq!(
        call(&app, &decision, &operator, Some(body("approved", true))).await,
        (StatusCode::OK, approved.clone())
    );
    let stored: (String, bool) = sqlx::query_as(
        "SELECT decided_as::text, single_operator FROM check_exception_decisions
         WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, ("operator".to_owned(), true));

    // The auditor and the activity log read the mark.
    let (_, seen) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={check_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(seen["exception"]["decision"]["singleOperator"], true);
    let event = decision_event(&app, &operator, &id).await;
    assert_eq!(event["exceptionDecision"]["singleOperator"], true);
    assert_eq!(event["exceptionDecision"]["proposedBy"]["id"], "operator");

    // The signed handoff of an engagement that selects the check revision carries the exception
    // with its mark.
    let binding = json!({"workspaceId":workspace,"memberId":"operator"});
    let (status, engagement) = call(&app, "/api/audit-engagements", &operator, Some(json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"audit","title":"Release audit",
        "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2026-02-01",
        "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31",
        "selections":[{"kind":"check","checkId":check,"evidenceRevisionDigest":check_digest}]
    }))).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = engagement["id"].as_str().unwrap();
    let (status, released) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/release"),
        &operator,
        Some(binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let exported = send(
        &app,
        &format!("/api/audit-engagements/{engagement}/export"),
        Some(&operator),
        ORIGIN,
        Some(binding),
    )
    .await;
    assert_eq!(exported.status(), StatusCode::OK);
    let bytes = to_bytes(exported.into_body(), 1024 * 1024).await.unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    let selected = &handoff["checks"][0];
    assert_eq!(selected["checkId"], json!(check));
    assert_eq!(selected["exception"]["id"], json!(id));
    assert_eq!(selected["exception"]["proposedBy"]["id"], "operator");
    assert_eq!(selected["exception"]["decision"]["singleOperator"], true);
    assert_eq!(selected["exception"]["decision"]["decidedAs"], "operator");
}

/// A decision an external reviewer recorded before exceptions were approved internally keeps its
/// decider, and the migration labels it with the reviewer role it was decided as.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn decisions_recorded_by_a_reviewer_before_the_migration_keep_their_decider() {
    let base = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    let name: String = format!("oc_exception_decider_{}", access::random_token().unwrap())
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .take(48)
        .collect();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    let pool = PgPool::connect_with(base.connect_options().as_ref().clone().database(&name))
        .await
        .unwrap();
    let full = &open_compliance_migrations::MIGRATOR;
    let mut earlier = sqlx::migrate::Migrator::DEFAULT;
    earlier.migrations = Cow::Owned(
        full.migrations
            .iter()
            .filter(|migration| migration.version < 121)
            .cloned()
            .collect(),
    );
    earlier.run(&pool).await.unwrap();
    // The check, its evidence receipt and the members are recorded the way the app recorded them
    // then; the proposal and the reviewer's decision as the earlier decision route stored them.
    let app = crate::app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, "legacy", "operator", Role::Operator, None).await;
    let check = failed_check(&pool, "legacy", 7, false).await;
    login(
        &app,
        &pool,
        "legacy",
        "reviewer",
        Role::Reviewer,
        Some(&check),
    )
    .await;
    let member = crate::access::Member {
        workspace_id: "legacy".to_owned(),
        member_id: "operator".to_owned(),
        role: Role::Operator,
        presets: vec![
            crate::capabilities::Preset::Administrator,
            crate::capabilities::Preset::ComplianceManager,
        ],
    };
    let mut tx = pool.begin().await.unwrap();
    let Ok(revision) =
        crate::check_review::evidence_revision(&state(&pool), &mut tx, &member, &check).await
    else {
        panic!("the legacy check has no evidence revision");
    };
    let Ok(()) = crate::check_review_store::save_receipt(
        &mut tx,
        &member,
        &check,
        &revision.digest,
        &revision.evidence,
        revision.capture_digest(),
    )
    .await
    else {
        panic!("the legacy evidence receipt was not saved");
    };
    tx.commit().await.unwrap();
    let digest = revision.digest;
    let exception: i64 = sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
             (workspace_id, check_id, evidence_revision_digest, owner_member_id, reason, expires_at,
              proposed_at, proposed_by_member_id, request_id)
         VALUES ('legacy', $1, $2, 'operator', 'Legacy proposal',
                 statement_timestamp() + interval '30 days', statement_timestamp() - interval '1 day',
                 'operator', 'legacy')
         RETURNING id",
    )
    .bind(&check)
    .bind(&digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
             (workspace_id, check_id, exception_id, decision, reason, decided_by_member_id, request_id)
         VALUES ('legacy', $1, $2, 'approved', 'Legacy decision', 'reviewer', 'legacy')",
    )
    .bind(&check)
    .bind(exception)
    .execute(&pool)
    .await
    .unwrap();
    full.run(&pool).await.unwrap();
    let kept: (String, String, bool) = sqlx::query_as(
        "SELECT decided_by_member_id, decided_as::text, single_operator
         FROM check_exception_decisions WHERE workspace_id = 'legacy' AND exception_id = $1",
    )
    .bind(exception)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, ("reviewer".to_owned(), "reviewer".to_owned(), false));
    let (status, read) = call(
        &app,
        &format!("/api/checks/{check}/exceptions?evidenceRevisionDigest={digest}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        read["exception"]["decision"]["decidedByMemberId"],
        "reviewer"
    );
    assert_eq!(read["exception"]["decision"]["decidedAs"], "reviewer");
    assert_eq!(read["exception"]["decision"]["singleOperator"], false);
    pool.close().await;
    // Best effort, as the other scratch databases: a server process still finishing on it (such
    // as autovacuum) may belong to a role this test cannot end.
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .execute(&base)
        .await;
}
