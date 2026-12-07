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

/// The workspace activity event that records the approval of `exception`.
async fn decision_event(app: &Router, operator: &str, exception: &str) -> Value {
    kind_event(app, operator, "check_exception_approved", exception).await
}

/// The workspace activity event of `kind` that names `exception`.
async fn kind_event(app: &Router, operator: &str, kind: &str, exception: &str) -> Value {
    let (status, activity) = call(app, "/api/workspace/activity", operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == kind && event["auditItemId"] == exception)
        .cloned()
        .unwrap_or_else(|| panic!("no {kind} event for {exception}: {activity}"))
}

/// Whether any person object in `value` carries its membership status.
fn names_status(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            (map.contains_key("id")
                && map.contains_key("displayName")
                && map.contains_key("active"))
                || map.values().any(names_status)
        }
        Value::Array(items) => items.iter().any(names_status),
        _ => false,
    }
}

/// Creates a control owned by `owner` with `extra` definition fields and returns its ID.
async fn control(
    app: &Router,
    operator: &str,
    workspace: &str,
    owner: &str,
    extra: Value,
) -> String {
    let mut body = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":format!("control-{owner}"),
        "title":format!("Control of {owner}"),"objective":"Approve releases.","scope":"Production",
        "ownerMemberId":owner,"applicability":"applicable","nextReviewOn":"2028-01-01"
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let (status, created) = call(app, "/api/controls", operator, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

/// Pins the check revision to the control as its evidence.
async fn link(
    app: &Router,
    operator: &str,
    workspace: &str,
    control: &str,
    check: &str,
    digest: &str,
) {
    let (status, linked) = call(
        app,
        &format!("/api/controls/{control}/evidence-links"),
        operator,
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","expectedRevision":1,
            "checkId":check,"evidenceRevisionDigest":digest}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
}

/// Proposes an exception on the check revision as the operator, owned by `owner`, with `extra`
/// proposal fields, and returns its ID.
async fn propose(
    app: &Router,
    operator: &str,
    workspace: &str,
    check: &str,
    digest: &str,
    owner: &str,
    extra: Value,
) -> String {
    let mut body = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":format!("p-{}", &check[check.len() - 12..]),
        "evidenceRevisionDigest":digest,"ownerMemberId":owner,
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
        "reason":"Release while the second approver is on leave.",
        "expiresAt":(Utc::now() + Duration::days(20)).to_rfc3339()
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let (status, proposed) = call(
        app,
        &format!("/api/checks/{check}/exceptions"),
        operator,
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    proposed["exception"]["id"].as_str().unwrap().to_owned()
}

/// The body of a decision by `member`.
fn decision_body(
    workspace: &str,
    member: &str,
    request: &str,
    digest: &str,
    decision: &str,
    single: bool,
) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"requestId":request,
        "evidenceRevisionDigest":digest,"decision":decision,
        "reason":"Second approval resumes on return.","singleOperator":single})
}

/// The exception decisions `cookie`'s My work asks for, by exception ID.
async fn asked_decisions(app: &Router, cookie: &str) -> Vec<String> {
    let (status, body) = call(app, "/api/my-work", cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap().clone())
        .filter(|item| item["kind"] == "exception_decision")
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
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
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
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
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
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

    // A retry that changes the mark is a different request.
    assert_eq!(
        call(&app, &decision, &operator, Some(body("approved", false))).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    // The auditor and the activity log read the mark.
    let (status, seen) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={check_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{seen}");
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
    // Every migration but 0123, so the app finds each table it reads; `full` then runs 0123.
    let mut earlier = sqlx::migrate::Migrator::DEFAULT;
    earlier.migrations = Cow::Owned(
        full.migrations
            .iter()
            .filter(|migration| migration.version != 123)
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
    // The event the earlier decision route recorded names no exception.
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, check_id)
         VALUES ('legacy', 'reviewer', 'check_exception_approved', $1)",
    )
    .bind(&check)
    .execute(&pool)
    .await
    .unwrap();
    full.run(&pool).await.unwrap();
    let (status, activity) = call(&app, "/api/workspace/activity", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let legacy_event = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "check_exception_approved")
        .unwrap_or_else(|| panic!("no legacy decision event: {activity}"));
    assert_eq!(legacy_event["memberId"], "reviewer");
    assert_eq!(legacy_event["checkId"], json!(check));
    assert_eq!(legacy_event["auditItemId"], Value::Null);
    assert_eq!(
        legacy_event
            .get("exceptionDecision")
            .unwrap_or(&Value::Null),
        &Value::Null
    );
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
    // Only an internal approver or, before the migration, an external reviewer decided one.
    assert!(
        sqlx::query(
            "UPDATE check_exception_decisions SET decided_as = 'tester'
             WHERE workspace_id = 'legacy'"
        )
        .execute(&pool)
        .await
        .is_err()
    );
    pool.close().await;
    // Best effort, as the other scratch databases: a server process still finishing on it (such
    // as autovacuum) may belong to a role this test cannot end.
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .execute(&base)
        .await;
}

/// An engagement's auditor holds no review grant on the check: the engagement alone lets them read
/// the exception on the selected revision, and the handoff names its people without whether they
/// still belong to the workspace, whoever exports it.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_engagement_auditor_reads_the_selected_exception_and_the_handoff_names_no_membership() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let auditor = login(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let excepted = failed_check(&pool, &workspace, 11, false).await;
    let excepted_digest = digest(&app, &operator, &excepted).await;
    let plain = failed_check(&pool, &workspace, 12, false).await;
    let plain_digest = digest(&app, &operator, &plain).await;
    let id = propose(
        &app,
        &operator,
        &workspace,
        &excepted,
        &excepted_digest,
        "owner",
        json!({}),
    )
    .await;
    let (status, decided) = call(
        &app,
        &format!("/api/checks/{excepted}/exceptions/{id}/decision"),
        &approver,
        Some(decision_body(
            &workspace,
            "approver",
            "ok",
            &excepted_digest,
            "approved",
            false,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");

    let binding = |member: &str| json!({"workspaceId":workspace,"memberId":member});
    let (status, engagement) = call(&app, "/api/audit-engagements", &operator, Some(json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"audit","title":"Release audit",
        "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2026-02-01",
        "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31",
        "selections":[
            {"kind":"check","checkId":excepted,"evidenceRevisionDigest":excepted_digest},
            {"kind":"check","checkId":plain,"evidenceRevisionDigest":plain_digest}
        ]
    }))).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = engagement["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/release"),
        &operator,
        Some(binding("operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    // The auditor opens the selected check in the engagement and reads the exception: proposer,
    // owner, approver, the role they decided as, the rule, the reason and the expiry.
    let pinned = format!(
        "/api/audit-engagements/{engagement}/checks/{excepted}/revisions/{excepted_digest}"
    );
    let (status, read) = call(&app, &pinned, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let exception = &read["exception"];
    assert_eq!(exception["id"], json!(id));
    assert_eq!(exception["proposedBy"]["id"], "operator");
    assert_eq!(exception["owner"]["id"], "owner");
    assert_eq!(exception["decision"]["decidedBy"]["id"], "approver");
    assert_eq!(exception["decision"]["decidedAs"], "operator");
    assert_eq!(exception["decision"]["singleOperator"], false);
    assert_eq!(
        exception["decision"]["reason"],
        "Second approval resumes on return."
    );
    assert_eq!(
        exception["reason"],
        "Release while the second approver is on leave."
    );
    assert_eq!(exception["expiresAt"], decided["exception"]["expiresAt"]);
    assert_eq!(read["coveredBy"], Value::Null);
    assert!(!names_status(exception), "{exception}");
    // An operator reads the same exception with membership status, as everywhere else.
    let (status, operator_read) = call(&app, &pinned, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{operator_read}");
    assert_eq!(operator_read["exception"]["proposedBy"]["active"], true);
    // A selected check revision with no exception reads none.
    let (status, plain_read) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/checks/{plain}/revisions/{plain_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{plain_read}");
    assert_eq!(plain_read["exception"], Value::Null);

    // The auditor records their own view on the engagement item and still cannot decide.
    let (status, noted) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/feedback"),
        &auditor,
        Some(json!({"workspaceId":workspace,"memberId":"auditor","requestId":"noted",
            "action":"disposition","disposition":"exception_noted","rationale":"Approved by management.",
            "selection":{"kind":"check","checkId":excepted,"evidenceRevisionDigest":excepted_digest}})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{noted}");
    assert_eq!(noted["disposition"], "exception_noted");

    // Exported by the auditor or by an operator, the handoff carries the exception without any
    // person's membership status, and no exception on the revision that has none.
    for (session, member) in [(&auditor, "auditor"), (&operator, "operator")] {
        let exported = send(
            &app,
            &format!("/api/audit-engagements/{engagement}/export"),
            Some(session),
            ORIGIN,
            Some(binding(member)),
        )
        .await;
        assert_eq!(exported.status(), StatusCode::OK, "{member}");
        let bytes = to_bytes(exported.into_body(), 1024 * 1024).await.unwrap();
        let handoff = crate::handoff_package::test_support::unpack(&bytes);
        let checks = handoff["checks"].as_array().unwrap();
        let with = checks
            .iter()
            .find(|item| item["checkId"] == json!(excepted))
            .unwrap();
        assert_eq!(
            with["exception"]["decision"]["decidedBy"]["id"], "approver",
            "{member}"
        );
        assert!(!names_status(&with["exception"]), "{member}: {with}");
        let without = checks
            .iter()
            .find(|item| item["checkId"] == json!(plain))
            .unwrap();
        assert!(without.get("exception").is_none(), "{member}: {without}");
        assert!(without.get("coveredBy").is_none(), "{member}: {without}");
    }
}

/// Who may decide is asked only of a decision still to be made; and each member who is not
/// independent is refused alone on a rejection too, and may approve alone only with the mark.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retries_and_settled_exceptions_answer_before_independence_and_no_conflict_rejects_alone() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let owner = login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let controller = login(&app, &pool, &workspace, "controller", Role::Operator, None).await;
    let check = failed_check(&pool, &workspace, 21, false).await;
    let check_digest = digest(&app, &operator, &check).await;
    let control_id = control(&app, &operator, &workspace, "controller", json!({})).await;
    link(
        &app,
        &operator,
        &workspace,
        &control_id,
        &check,
        &check_digest,
    )
    .await;
    let id = propose(
        &app,
        &operator,
        &workspace,
        &check,
        &check_digest,
        "owner",
        json!({}),
    )
    .await;
    let decision = format!("/api/checks/{check}/exceptions/{id}/decision");
    let body = |member: &str, request: &str, decision: &str, single: bool| {
        decision_body(&workspace, member, request, &check_digest, decision, single)
    };

    // The proposer, the owner and the control owner cannot reject it alone either.
    for (member, session, refusal) in [
        ("operator", &operator, "approver_is_proposer"),
        ("owner", &owner, "approver_is_exception_owner"),
        ("controller", &controller, "approver_owns_control"),
    ] {
        assert_eq!(
            call(
                &app,
                &decision,
                session,
                Some(body(member, "reject", "rejected", false))
            )
            .await,
            (StatusCode::FORBIDDEN, json!({ "error": refusal })),
            "{member}"
        );
    }
    // The control owner, who neither proposed nor owns it, approves alone with the mark.
    let (status, alone) = call(
        &app,
        &decision,
        &controller,
        Some(body("controller", "alone", "approved", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alone}");
    assert_eq!(alone["exception"]["decision"]["singleOperator"], true);
    // A replay that drops the mark is a different request, not a question of independence.
    assert_eq!(
        call(
            &app,
            &decision,
            &controller,
            Some(body("controller", "alone", "approved", false))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    // The control passes to the approver; the exact retry still answers the recorded decision.
    let (status, revised) = call(
        &app,
        &format!("/api/controls/{control_id}/revisions"),
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"handover","expectedRevision":1,
            "title":"Control of controller","objective":"Approve releases.","scope":"Production",
            "ownerMemberId":"approver","applicability":"applicable","nextReviewOn":"2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(
        call(
            &app,
            &decision,
            &controller,
            Some(body("controller", "alone", "approved", true))
        )
        .await,
        (StatusCode::OK, alone.clone())
    );
    // A decided exception is decided, whoever asks and however.
    for (member, session) in [("operator", &operator), ("approver", &approver)] {
        assert_eq!(
            call(
                &app,
                &decision,
                session,
                Some(body(member, "late", "approved", false))
            )
            .await,
            (
                StatusCode::CONFLICT,
                json!({"error":"exception_already_decided"})
            ),
            "{member}"
        );
    }

    // An owner who did not propose it approves alone only with the mark.
    let second = failed_check(&pool, &workspace, 22, false).await;
    let second_digest = digest(&app, &operator, &second).await;
    let owned = propose(
        &app,
        &operator,
        &workspace,
        &second,
        &second_digest,
        "owner",
        json!({}),
    )
    .await;
    let owned_decision = format!("/api/checks/{second}/exceptions/{owned}/decision");
    let owned_body = |single: bool| {
        decision_body(
            &workspace,
            "owner",
            "owned",
            &second_digest,
            "approved",
            single,
        )
    };
    assert_eq!(
        call(&app, &owned_decision, &owner, Some(owned_body(false))).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"approver_is_exception_owner"})
        )
    );
    let (status, approved) = call(&app, &owned_decision, &owner, Some(owned_body(true))).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(
        approved["exception"]["decision"]["decidedByMemberId"],
        "owner"
    );
    assert_eq!(approved["exception"]["decision"]["singleOperator"], true);

    // An independent rejection names its exception in the activity log, with the proposer and the
    // rule that allowed it. The approver now owns the control of this repository's change checks,
    // so another member decides.
    let independent = login(&app, &pool, &workspace, "independent", Role::Operator, None).await;
    let third = failed_check(&pool, &workspace, 23, false).await;
    let third_digest = digest(&app, &operator, &third).await;
    let rejected = propose(
        &app,
        &operator,
        &workspace,
        &third,
        &third_digest,
        "owner",
        json!({}),
    )
    .await;
    let (status, refused) = call(
        &app,
        &format!("/api/checks/{third}/exceptions/{rejected}/decision"),
        &independent,
        Some(decision_body(
            &workspace,
            "independent",
            "no",
            &third_digest,
            "rejected",
            false,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{refused}");
    let event = kind_event(&app, &operator, "check_exception_rejected", &rejected).await;
    assert_eq!(event["memberId"], "independent");
    assert_eq!(event["checkId"], json!(third));
    assert_eq!(event["exceptionDecision"]["proposedBy"]["id"], "operator");
    assert_eq!(event["exceptionDecision"]["decidedAs"], "operator");
    assert_eq!(event["exceptionDecision"]["singleOperator"], false);

    // Once the check's evidence has moved, the proposal can no longer be decided, and the proposer
    // and an independent approver claiming the mark are told that before who may decide is asked.
    let fourth = failed_check(&pool, &workspace, 24, false).await;
    let fourth_digest = digest(&app, &operator, &fourth).await;
    let moved = propose(
        &app,
        &operator,
        &workspace,
        &fourth,
        &fourth_digest,
        "owner",
        json!({}),
    )
    .await;
    sqlx::query(
        "UPDATE checks SET description='Later local metadata' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&fourth)
    .execute(&pool)
    .await
    .unwrap();
    let moved_decision = format!("/api/checks/{fourth}/exceptions/{moved}/decision");
    for (member, session, single) in [
        ("operator", &operator, false),
        ("independent", &independent, true),
    ] {
        assert_eq!(
            call(
                &app,
                &moved_decision,
                session,
                Some(decision_body(
                    &workspace,
                    member,
                    "moved",
                    &fourth_digest,
                    "approved",
                    single
                ))
            )
            .await,
            (StatusCode::CONFLICT, json!({"error":"revision_changed"})),
            "{member}"
        );
    }
}

/// A control has the check as evidence without a pin of its own: its automated test is the check's
/// rule, one of its active evidence items is provided by that rule, or a GitHub change check of
/// the same repository is pinned to it. Its owner, and the owner of the compensating control the
/// exception relies on, are not independent approvers, and My work does not ask them.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn owners_of_controls_the_check_is_evidence_for_without_a_pin_and_of_the_compensating_control_are_refused()
 {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let mut sessions = Vec::new();
    for member in ["automator", "itemowner", "pinner", "compensator", "retired"] {
        sessions.push((
            member,
            login(&app, &pool, &workspace, member, Role::Operator, None).await,
        ));
    }
    let check = failed_check(&pool, &workspace, 31, false).await;
    let check_digest = digest(&app, &operator, &check).await;
    // Another change check of the same repository, pinned to the pinner's control.
    let earlier = failed_check(&pool, &workspace, 32, false).await;
    let earlier_digest = digest(&app, &operator, &earlier).await;
    let rule = crate::github_approval::RULE_VERSION;
    control(
        &app,
        &operator,
        &workspace,
        "automator",
        json!({"evidenceCadence":"continuous_automated","automatedRule":rule}),
    )
    .await;
    let pinned = control(&app, &operator, &workspace, "pinner", json!({})).await;
    link(
        &app,
        &operator,
        &workspace,
        &pinned,
        &earlier,
        &earlier_digest,
    )
    .await;
    let compensating = control(&app, &operator, &workspace, "compensator", json!({})).await;
    // Evidence items provided by the rule: one active, one retired.
    for (member, status) in [("itemowner", "active"), ("retired", "retired")] {
        let control_id = control(&app, &operator, &workspace, member, json!({})).await;
        sqlx::query(
            "WITH item AS (
                 INSERT INTO control_evidence_items (workspace_id, control_id, created_by_member_id, request_id)
                 VALUES ($1, $2::bigint, 'operator', $3) RETURNING id
             )
             INSERT INTO control_evidence_item_revisions
                 (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
             SELECT $1, item.id, 1, jsonb_build_object('type', 'automated', 'rule', $4::text), $5, 'operator', $3
             FROM item",
        )
        .bind(&workspace)
        .bind(&control_id)
        .bind(format!("item-{member}"))
        .bind(rule)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }
    let id = propose(
        &app,
        &operator,
        &workspace,
        &check,
        &check_digest,
        "owner",
        json!({"compensatingControl":{"controlId":compensating,"controlRevision":1}}),
    )
    .await;
    let decision = format!("/api/checks/{check}/exceptions/{id}/decision");
    for (member, session) in &sessions {
        let expected = if *member == "retired" {
            (StatusCode::OK, None)
        } else {
            (
                StatusCode::FORBIDDEN,
                Some(json!({"error":"approver_owns_control"})),
            )
        };
        if expected.0 == StatusCode::OK {
            // A retired item provides nothing: its owner is asked, as an independent approver.
            assert_eq!(
                asked_decisions(&app, session).await,
                std::slice::from_ref(&id),
                "{member}"
            );
            continue;
        }
        assert_eq!(
            call(
                &app,
                &decision,
                session,
                Some(decision_body(
                    &workspace,
                    member,
                    "self",
                    &check_digest,
                    "approved",
                    false
                ))
            )
            .await,
            (expected.0, expected.1.unwrap()),
            "{member}"
        );
        assert!(asked_decisions(&app, session).await.is_empty(), "{member}");
    }
    assert_eq!(
        asked_decisions(&app, &approver).await,
        std::slice::from_ref(&id)
    );
    let (status, decided) = call(
        &app,
        &decision,
        &approver,
        Some(decision_body(
            &workspace,
            "approver",
            "ok",
            &check_digest,
            "approved",
            false,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
}

/// A control owner is refused across the runs of a connector rule and target, by the control's
/// current owner; and the single-operator mark of the exception follows every later run it
/// covers: the run's read, the readiness list, the risk it accepts, the engagement and its handoff.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connector_control_owners_are_refused_across_runs_and_the_mark_follows_covered_runs() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let controller = login(&app, &pool, &workspace, "controller", Role::Operator, None).await;
    let successor = login(&app, &pool, &workspace, "successor", Role::Operator, None).await;
    let auditor = login(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let now = Utc::now();
    let run = |hours: i64| {
        crate::remediation_tasks::tests::record_google_run(
            &pool,
            &workspace,
            "C05tenant",
            now - Duration::hours(hours),
            &[true, false],
            None,
        )
    };
    let first = run(10).await;
    let first_digest = digest(&app, &operator, &first).await;
    let control_id = control(&app, &operator, &workspace, "controller", json!({})).await;
    link(
        &app,
        &operator,
        &workspace,
        &control_id,
        &first,
        &first_digest,
    )
    .await;
    let second = run(8).await;
    let second_digest = digest(&app, &operator, &second).await;
    let (status, risk) = call(
        &app,
        "/api/program/risks",
        &operator,
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"risk",
            "title":"Admins without 2SV","riskStatement":"An admin account may be taken over.",
            "ownerMemberId":"operator"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap().to_owned();
    let id = propose(
        &app,
        &operator,
        &workspace,
        &second,
        &second_digest,
        "operator",
        json!({"riskId":risk_id}),
    )
    .await;
    let decision = format!("/api/checks/{second}/exceptions/{id}/decision");
    let body = |member: &str| {
        decision_body(
            &workspace,
            member,
            "self",
            &second_digest,
            "approved",
            false,
        )
    };
    // The control's evidence is the first run; the exception is on the second.
    assert_eq!(
        call(&app, &decision, &controller, Some(body("controller"))).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"approver_owns_control"})
        )
    );
    // Once the control has a new owner, that owner is refused instead.
    let (status, revised) = call(
        &app,
        &format!("/api/controls/{control_id}/revisions"),
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"handover","expectedRevision":1,
            "title":"Control of controller","objective":"Approve releases.","scope":"Production",
            "ownerMemberId":"successor","applicability":"applicable","nextReviewOn":"2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(
        call(&app, &decision, &successor, Some(body("successor"))).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"approver_owns_control"})
        )
    );
    assert_eq!(
        asked_decisions(&app, &controller).await,
        std::slice::from_ref(&id)
    );
    assert!(asked_decisions(&app, &successor).await.is_empty());

    // The proposer approves alone, with the mark; the next failing run is covered.
    let mut alone = body("operator");
    alone["singleOperator"] = json!(true);
    let (status, approved) = call(&app, &decision, &operator, Some(alone)).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    // Coverage starts when the exception is approved: the run arrives after.
    let covered = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C05tenant",
        Utc::now(),
        &[true, false],
        None,
    )
    .await;
    let covered_digest = digest(&app, &operator, &covered).await;
    let (status, read) = call(
        &app,
        &format!("/api/checks/{covered}/exceptions?evidenceRevisionDigest={covered_digest}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["coveredBy"]["exceptionId"], json!(id));
    assert_eq!(read["coveredBy"]["singleOperator"], true);
    assert_eq!(read["coveredBy"]["decidedAs"], "operator");

    let (status, readiness) =
        call(&app, "/api/workspace/readiness/exceptions", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let row = readiness["exceptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["exceptionId"] == json!(id))
        .unwrap_or_else(|| panic!("no readiness row: {readiness}"));
    assert_eq!(row["singleOperator"], true);
    assert_eq!(row["decidedAs"], "operator");

    let (status, risks) = call(&app, "/api/program/risks", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    let risk = risks["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|risk| risk["id"] == json!(risk_id))
        .unwrap();
    assert_eq!(risk["exceptions"][0]["id"], json!(id));
    assert_eq!(risk["exceptions"][0]["singleOperator"], true);

    // An engagement that selects the covered run shows the covering exception with its mark to
    // the auditor, and the handoff carries it without membership status.
    let today = Utc::now().date_naive();
    let (status, engagement) = call(&app, "/api/audit-engagements", &operator, Some(json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"audit","title":"Admin audit",
        "reviewerMemberId":"auditor","periodFrom":(today - Duration::days(1)).to_string(),
        "periodUntil":(today + Duration::days(1)).to_string(),
        "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31",
        "selections":[{"kind":"check","checkId":covered,"evidenceRevisionDigest":covered_digest}]
    }))).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = engagement["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/release"),
        &operator,
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let (status, pinned) = call(
        &app,
        &format!("/api/audit-engagements/{engagement}/checks/{covered}/revisions/{covered_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    assert_eq!(pinned["exception"], Value::Null);
    assert_eq!(pinned["coveredBy"]["exceptionId"], json!(id));
    assert_eq!(pinned["coveredBy"]["singleOperator"], true);
    assert!(!names_status(&pinned["coveredBy"]), "{pinned}");
    let exported = send(
        &app,
        &format!("/api/audit-engagements/{engagement}/export"),
        Some(&auditor),
        ORIGIN,
        Some(json!({"workspaceId":workspace,"memberId":"auditor"})),
    )
    .await;
    assert_eq!(exported.status(), StatusCode::OK);
    let bytes = to_bytes(exported.into_body(), 1024 * 1024).await.unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    let selected = &handoff["checks"][0];
    assert_eq!(selected["checkId"], json!(covered));
    assert_eq!(selected["coveredBy"]["exceptionId"], json!(id));
    assert_eq!(selected["coveredBy"]["singleOperator"], true);
    assert_eq!(selected["coveredBy"]["decidedAs"], "operator");
    assert!(!names_status(&selected["coveredBy"]), "{selected}");
}

/// Records a failed run of GitHub's branch protection rule on the repository with GitHub ID
/// `repository`, finished `hours` ago, and returns its check ID.
async fn branch_protection_run(
    pool: &PgPool,
    workspace: &str,
    repository: &str,
    hours: i64,
) -> String {
    use crate::connector_contract::{CheckResult, Collection, CollectionRun, Coverage, Target};
    let finished = Utc::now() - Duration::hours(hours);
    let rule = crate::github_tests::rules::BRANCH_PROTECTED;
    let result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: repository.to_owned(),
                name: "acme/payments".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![repository.to_owned()],
                window_from: None,
                as_of: finished,
                collector_version: "exception-test@1",
                started_at: finished,
                finished_at: finished,
            },
            coverage: Coverage::complete(),
        },
        crate::connector_contract::Outcome::Failed,
        Vec::new(),
        format!("{} on {repository}.", rule.title),
    );
    let mut tx = pool.begin().await.unwrap();
    let id = crate::connector_contract::store::record(&mut tx, workspace, &result)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    id
}

/// A pinned check stands for every run of its connector rule and target, GitHub's settings rules
/// included, and a pinned GitHub change check for the change checks of its repository by GitHub's
/// repository ID: a renamed repository is the same one, a repository that took over the name is
/// another, and a capture recorded without the ID is matched by the name. The decision refuses
/// exactly the control owners My work leaves out.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_owners_follow_a_github_repository_by_its_id_and_a_settings_rule_across_runs() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let pinner = login(&app, &pool, &workspace, "pinner", Role::Operator, None).await;
    let guardian = login(&app, &pool, &workspace, "guardian", Role::Operator, None).await;
    let change = |number: u64, name: &'static str, id: Option<u64>| {
        failed_change_check(
            &pool,
            &workspace,
            number,
            Some((("acme", name), id.and_then(std::num::NonZeroU64::new))),
        )
    };

    // The pinner's control pins pull request 41 of acme/payments, GitHub repository 42; the
    // guardian's control pins an earlier run of branch protection on that repository.
    let pinned = change(41, "payments", Some(42)).await;
    let pinned_digest = digest(&app, &operator, &pinned).await;
    let pinner_control = control(&app, &operator, &workspace, "pinner", json!({})).await;
    link(
        &app,
        &operator,
        &workspace,
        &pinner_control,
        &pinned,
        &pinned_digest,
    )
    .await;
    let earlier = branch_protection_run(&pool, &workspace, "42", 10).await;
    let earlier_digest = digest(&app, &operator, &earlier).await;
    let guardian_control = control(&app, &operator, &workspace, "guardian", json!({})).await;
    link(
        &app,
        &operator,
        &workspace,
        &guardian_control,
        &earlier,
        &earlier_digest,
    )
    .await;

    let mut proposed = Vec::new();
    for check in [
        // Repository 42 after it was renamed.
        change(43, "billing", Some(42)).await,
        // Another repository that took over the name acme/payments.
        change(44, "payments", Some(77)).await,
        // A capture of acme/payments recorded without the repository ID.
        change(45, "payments", None).await,
        // A later run of branch protection on repository 42.
        branch_protection_run(&pool, &workspace, "42", 8).await,
    ] {
        let check_digest = digest(&app, &operator, &check).await;
        let id = propose(
            &app,
            &operator,
            &workspace,
            &check,
            &check_digest,
            "operator",
            json!({}),
        )
        .await;
        proposed.push((check, check_digest, id));
    }
    let [renamed, taken_over, unnumbered, later] = &proposed[..] else {
        unreachable!()
    };
    // Each is asked for the exceptions they are independent of, and only for those.
    let pinner_asked = asked_decisions(&app, &pinner).await;
    let guardian_asked = asked_decisions(&app, &guardian).await;
    assert_eq!((pinner_asked.len(), guardian_asked.len()), (2, 3));
    for ((check, check_digest, id), member, session, independent) in [
        (renamed, "pinner", &pinner, false),
        (unnumbered, "pinner", &pinner, false),
        (later, "guardian", &guardian, false),
        (taken_over, "pinner", &pinner, true),
        (later, "pinner", &pinner, true),
        (renamed, "guardian", &guardian, true),
    ] {
        let asked = if member == "pinner" {
            &pinner_asked
        } else {
            &guardian_asked
        };
        assert_eq!(asked.contains(id), independent, "{member} asked on {check}");
        let (status, body) = call(
            &app,
            &format!("/api/checks/{check}/exceptions/{id}/decision"),
            session,
            Some(decision_body(
                &workspace,
                member,
                &format!("{member}-{id}"),
                check_digest,
                "approved",
                false,
            )),
        )
        .await;
        if independent {
            assert_eq!(status, StatusCode::OK, "{member} on {check}: {body}");
        } else {
            assert_eq!(
                (status, body),
                (
                    StatusCode::FORBIDDEN,
                    json!({"error":"approver_owns_control"})
                ),
                "{member} on {check}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_exception_records_structured_reason_code_for_auditor_and_handoff_export() {
    let pool = migrated().await;
    let workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(state(&pool), Path::new("unused"));
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let _owner = login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;

    let excepted = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C09reason",
        Utc::now() - Duration::hours(2),
        &[true, false],
        None,
    )
    .await;
    let excepted_digest = digest(&app, &operator, &excepted).await;
    let auditor = login(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some(&excepted),
    )
    .await;

    let route = format!("/api/checks/{excepted}/exceptions");
    let expires = (Utc::now() + Duration::days(20)).to_rfc3339();
    // Missing or unknown reasonCode is refused with 400 invalid_request.
    assert_eq!(
        call(
            &app,
            &route,
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "missing-code",
                "evidenceRevisionDigest": excepted_digest, "ownerMemberId": "owner",
                "reason": "Missing code.", "expiresAt": expires
            })),
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    assert_eq!(
        call(
            &app,
            &route,
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "unknown-code",
                "evidenceRevisionDigest": excepted_digest, "ownerMemberId": "owner",
                "reasonCode": "NOT_A_REASON_CODE", "reason": "Unknown code.",
                "expiresAt": expires
            })),
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    let proposal = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "reason-code-proposal",
        "evidenceRevisionDigest": excepted_digest, "ownerMemberId": "owner",
        "reasonCode": "PROPORTIONALITY_COST_VS_IMPACT",
        "reason": "  Hardware rollout costs outweigh single-account impact. ",
        "expiresAt": expires
    });
    let (status, proposed) = call(&app, &route, &operator, Some(proposal.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    assert_eq!(
        proposed["exception"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );
    assert_eq!(
        proposed["exception"]["reason"],
        "Hardware rollout costs outweigh single-account impact."
    );
    let exception_id = proposed["exception"]["id"].as_str().unwrap().to_owned();

    // Replay with the same requestId and same reasonCode returns 200 OK; changing reasonCode
    // returns 409 request_id_reused.
    let (status, replayed) = call(&app, &route, &operator, Some(proposal.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["exception"], proposed["exception"]);
    let mut changed_code = proposal;
    changed_code["reasonCode"] = json!("SHARED_CLOUD_PLATFORM_LIMITATION");
    assert_eq!(
        call(&app, &route, &operator, Some(changed_code)).await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Every risk-acceptance reason code is accepted on check exception proposals.
    for (idx, code) in [
        "RESIDUAL_RISK_WITHIN_APPETITE",
        "SHARED_CLOUD_PLATFORM_LIMITATION",
        "INSURED_OR_CONTRACTUALLY_CAPPED",
    ]
    .into_iter()
    .enumerate()
    {
        let check = failed_check(&pool, &workspace, 900 + idx as u64, false).await;
        let check_digest = digest(&app, &operator, &check).await;
        let (status, created) = call(
            &app,
            &format!("/api/checks/{check}/exceptions"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "requestId": format!("code-{idx}"),
                "evidenceRevisionDigest": check_digest, "ownerMemberId": "owner",
                "reasonCode": code, "reason": format!("Reason for {code}."),
                "expiresAt": expires
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{code}: {created}");
        assert_eq!(created["exception"]["reasonCode"], code);
    }

    // Approve the proposal and record a later failing run of the same subject so coverage applies.
    let (status, approved) = call(
        &app,
        &format!("{route}/{exception_id}/decision"),
        &approver,
        Some(decision_body(
            &workspace,
            "approver",
            "approve-reason",
            &excepted_digest,
            "approved",
            false,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(
        approved["exception"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );

    let covered = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C09reason",
        Utc::now(),
        &[true, false],
        None,
    )
    .await;
    let covered_digest = digest(&app, &operator, &covered).await;
    let (status, covered_read) = call(
        &app,
        &format!("/api/checks/{covered}/exceptions?evidenceRevisionDigest={covered_digest}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{covered_read}");
    assert_eq!(
        covered_read["coveredBy"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );
    assert_eq!(
        covered_read["coveredBy"]["reason"],
        "Hardware rollout costs outweigh single-account impact."
    );

    // Direct auditor read on the check carries reasonCode.
    let (status, direct_auditor) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={excepted_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{direct_auditor}");
    assert_eq!(
        direct_auditor["exception"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );

    // Audit engagement read and signed handoff export carry reasonCode on both the excepted check
    // and the covered check.
    let today = Utc::now().date_naive();
    let (status, engagement) = call(
        &app,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "reason-audit",
            "title": "Exception reason audit", "reviewerMemberId": "auditor",
            "periodFrom": (today - Duration::days(1)).to_string(),
            "periodUntil": (today + Duration::days(1)).to_string(),
            "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
            "selections": [
                {"kind": "check", "checkId": excepted, "evidenceRevisionDigest": excepted_digest},
                {"kind": "check", "checkId": covered, "evidenceRevisionDigest": covered_digest}
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement_id = engagement["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("/api/audit-engagements/{engagement_id}/release"),
        &operator,
        Some(json!({"workspaceId": workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    let (status, pinned_excepted) = call(
        &app,
        &format!(
            "/api/audit-engagements/{engagement_id}/checks/{excepted}/revisions/{excepted_digest}"
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned_excepted}");
    assert_eq!(
        pinned_excepted["exception"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );

    let (status, pinned_covered) = call(
        &app,
        &format!(
            "/api/audit-engagements/{engagement_id}/checks/{covered}/revisions/{covered_digest}"
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned_covered}");
    assert_eq!(
        pinned_covered["coveredBy"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );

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
    let checks = handoff["checks"].as_array().unwrap();
    let exported_excepted = checks
        .iter()
        .find(|row| row["checkId"] == json!(excepted))
        .unwrap();
    assert_eq!(
        exported_excepted["exception"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );
    let exported_covered = checks
        .iter()
        .find(|row| row["checkId"] == json!(covered))
        .unwrap();
    assert_eq!(
        exported_covered["coveredBy"]["reasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );

    // Database CHECK refuses unknown reason codes while allowing NULL for pre-migration proposals.
    let exception_pk = exception_id.parse::<i64>().unwrap();
    let bad_code = sqlx::query(
        "UPDATE check_exception_proposals SET reason_code = 'NOT_A_CODE'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(exception_pk)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        bad_code.as_database_error().unwrap().code().as_deref(),
        Some("23514"),
        "{bad_code}"
    );
    sqlx::query(
        "UPDATE check_exception_proposals SET reason_code = NULL
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(exception_pk)
    .execute(&pool)
    .await
    .unwrap();
    let (status, legacy_read) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={excepted_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_read}");
    assert_eq!(legacy_read["exception"]["reasonCode"], Value::Null);
}
