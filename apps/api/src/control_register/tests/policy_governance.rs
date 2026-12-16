use std::borrow::Cow;

use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;

const POLICIES: &str = "/api/program/policies";
const MINE: &str = "/api/policy-acknowledgements";
/// The policy list narrowed to in-force policies past their next review date.
const DUE: &str = "/api/program/policies?review=overdue";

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

async fn download(app: &Router, path: &str, cookie: &str) -> (StatusCode, String, String) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let kind = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let disposition = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, kind, disposition)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_versions_need_independent_approval_and_take_effect_on_their_date() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "staff", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &beta, "approver", Role::Operator).await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let actor = |member: &str, request: &str| json!({"workspaceId":workspace,"memberId":member,"requestId":request});

    let mut creation = actor("author", "policy");
    creation["title"] = json!("Access policy");
    creation["content"] = json!("Purpose.\n\nAccess is reviewed yearly.\n\nOwners approve access.");
    let (status, created) = call(&app, POLICIES, Some(&author), Some(creation)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let policy = format!("{POLICIES}/{id}");
    let revisions = format!("{policy}/revisions");
    let at = |revision: i32, action: &str| format!("{revisions}/{revision}/{action}");

    // Submission moves a draft into review; replay and stale requests behave like other writers.
    let submit = actor("author", "submit-one");
    let (status, submitted) =
        call(&app, &at(1, "submit"), Some(&author), Some(submit.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    assert_eq!(submitted["revision"]["state"], "in_review");
    let (status, replay) = call(&app, &at(1, "submit"), Some(&author), Some(submit.clone())).await;
    assert_eq!((status, &replay), (StatusCode::OK, &submitted));
    assert_eq!(
        call(&app, &at(2, "submit"), Some(&author), Some(submit)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(
        call(
            &app,
            &at(1, "submit"),
            Some(&author),
            Some(actor("author", "again"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_not_draft"}))
    );

    // Acceptance 1: the author cannot approve without the single-operator choice.
    let mut own = actor("author", "own-approval");
    own["decision"] = json!("approved");
    own["reason"] = json!("Ready.");
    assert_eq!(
        call(&app, &at(1, "review"), Some(&author), Some(own.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"independent_approver_required"})
        )
    );
    let mut misused = actor("approver", "misused");
    misused["decision"] = json!("approved");
    misused["reason"] = json!("Ready.");
    misused["singleOperator"] = json!(true);
    assert_eq!(
        call(&app, &at(1, "review"), Some(&approver), Some(misused))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let today = utc_day(&pool, 0).await;
    own["singleOperator"] = json!(true);
    own["effectiveFrom"] = json!(today);
    let (status, approved) = call(&app, &at(1, "review"), Some(&author), Some(own.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    assert_eq!(approved["revision"]["review"]["singleOperator"], true);
    assert_eq!(approved["revision"]["state"], "in_force");
    assert_eq!(
        approved["revision"]["publication"]["approvalRecorded"],
        true
    );
    let (status, replay) = call(&app, &at(1, "review"), Some(&author), Some(own.clone())).await;
    assert_eq!((status, &replay), (StatusCode::OK, &approved));
    let mut changed = own.clone();
    changed["effectiveFrom"] = json!(utc_day(&pool, 1).await);
    assert_eq!(
        call(&app, &at(1, "review"), Some(&author), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let (status, kind, disposition) = download(&app, &at(1, "export"), &author).await;
    assert_eq!(status, StatusCode::OK);
    assert!(kind.starts_with("text/markdown"));
    assert!(disposition.starts_with("attachment;"));

    // Acceptance 4 setup: a participant acknowledges revision 1.
    let mut grant = actor("author", "grant-one");
    grant["recipientMemberId"] = json!("staff");
    let (status, assigned) =
        call(&app, &at(1, "acknowledgements"), Some(&author), Some(grant)).await;
    assert_eq!(status, StatusCode::CREATED, "{assigned}");
    let assignment = assigned["assignment"]["id"].as_str().unwrap().to_owned();
    let (status, pinned) = call(
        &app,
        &format!("{MINE}/{assignment}"),
        Some(&participant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    let mut ack = json!({"workspaceId":workspace,"memberId":"staff","requestId":"ack-one"});
    ack["revisionDigest"] = pinned["policy"]["revisionDigest"].clone();
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{assignment}/acknowledge"),
            Some(&participant),
            Some(ack)
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Acceptance 5: a minor version needs a reason.
    let mut minor = actor("author", "draft-two");
    minor["expectedRevision"] = json!(1);
    minor["title"] = json!("Access policy");
    minor["content"] =
        json!("Purpose.\n\nAccess is reviewed every quarter.\n\nOwners approve access.");
    minor["changeClass"] = json!("minor");
    assert_eq!(
        call(&app, &revisions, Some(&author), Some(minor.clone()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut unclassified = minor.clone();
    unclassified.as_object_mut().unwrap().remove("changeClass");
    assert_eq!(
        call(&app, &revisions, Some(&author), Some(unclassified))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    minor["changeReason"] = json!("Review frequency wording.");
    let (status, second) = call(&app, &revisions, Some(&author), Some(minor)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["revision"]["change"]["class"], "minor");

    // Acceptance 3: the comparison shows the changed paragraph.
    let comparison = format!("{policy}/comparison?from=1&to=2");
    let (status, compared) = call(&app, &comparison, Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{compared}");
    let changes = compared["changes"].as_array().unwrap();
    assert!(changes.contains(&json!({"kind":"removed","text":"Access is reviewed yearly."})));
    assert!(changes.contains(&json!({"kind":"added","text":"Access is reviewed every quarter."})));
    assert_eq!(
        call(
            &app,
            &format!("{policy}/comparison?from=1&to=9"),
            Some(&approver),
            None
        )
        .await,
        hidden
    );

    // Acceptance 2: approved today, effective next month; revision 1 stays in force.
    let next_month = utc_day(&pool, 30).await;
    let mut approval = actor("approver", "approve-two");
    approval["decision"] = json!("approved");
    approval["reason"] = json!("Independent approval.");
    approval["effectiveFrom"] = json!(utc_day(&pool, -1).await);
    assert_eq!(
        call(
            &app,
            &at(2, "review"),
            Some(&approver),
            Some(approval.clone())
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    approval["effectiveFrom"] = json!(next_month);
    approval["nextReviewOn"] = json!(utc_day(&pool, 395).await);
    let (status, scheduled) = call(&app, &at(2, "review"), Some(&approver), Some(approval)).await;
    assert_eq!(status, StatusCode::CREATED, "{scheduled}");
    assert_eq!(scheduled["revision"]["state"], "approved");
    assert_eq!(scheduled["revision"]["review"]["singleOperator"], false);
    assert_eq!(
        scheduled["revision"]["publication"]["supersedesRevision"],
        1
    );
    let (_, detail) = call(&app, &policy, Some(&author), None).await;
    assert_eq!(detail["policy"]["inForceRevision"], 1);
    assert_eq!(detail["inForceRevision"]["revision"], 1);
    let mut early = actor("author", "grant-two");
    early["recipientMemberId"] = json!("staff");
    let (status, scheduled_grant) =
        call(&app, &at(2, "acknowledgements"), Some(&author), Some(early)).await;
    assert_eq!(status, StatusCode::CREATED, "{scheduled_grant}");
    let scheduled_id = scheduled_grant["assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{scheduled_id}"),
            Some(&participant),
            None
        )
        .await,
        hidden
    );
    let (_, mine) = call(&app, MINE, Some(&participant), None).await;
    assert_eq!(mine["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(mine["assignments"][0]["id"], assignment.as_str());

    sqlx::query("UPDATE program_policy_publications SET effective_from=(statement_timestamp() AT TIME ZONE 'UTC')::date WHERE workspace_id=$1 AND policy_id=$2 AND revision=2")
        .bind(&workspace).bind(id.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let (_, detail) = call(&app, &policy, Some(&author), None).await;
    assert_eq!(detail["policy"]["inForceRevision"], 2);
    let (_, history) = call(&app, &revisions, Some(&author), None).await;
    assert_eq!(history["revisions"][1]["state"], "superseded");

    // Acceptances 4 and 7: revision 1 keeps its acknowledgement; participants read only the revision in force.
    let (_, kept) = call(&app, &at(1, "acknowledgements"), Some(&author), None).await;
    assert_eq!(kept["assignments"][0]["id"], assignment.as_str());
    assert!(kept["assignments"][0]["acknowledgedAt"].is_string());
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{assignment}"),
            Some(&participant),
            None
        )
        .await,
        hidden
    );
    let (status, current) = call(
        &app,
        &format!("{MINE}/{scheduled_id}"),
        Some(&participant),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{current}");

    // Acceptance 8 and 7: other roles and other workspaces see nothing.
    let mut draft_three = actor("author", "draft-three");
    draft_three["expectedRevision"] = json!(2);
    draft_three["title"] = json!("Access policy");
    draft_three["content"] = json!("Unpublished draft.");
    draft_three["changeClass"] = json!("material");
    assert_eq!(
        call(&app, &revisions, Some(&author), Some(draft_three))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(
            &app,
            &at(2, "submit"),
            Some(&author),
            Some(actor("author", "stale-submit"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let governance = format!("{policy}/governance");
    let periodic = format!("{policy}/periodic-reviews");
    let retire = format!("{policy}/retire");
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(call(&app, DUE, Some(cookie), None).await, wrong_role);
    }
    let (status, foreign_due) = call(&app, DUE, Some(&foreign), None).await;
    assert_eq!(
        (status, &foreign_due["policies"]),
        (StatusCode::OK, &json!([]))
    );
    let next_year = utc_day(&pool, 365).await;
    for (cookie, workspace_id, member, refused) in [
        (&reviewer, &workspace, "reviewer", &wrong_role),
        (&tester, &workspace, "tester", &wrong_role),
        (&participant, &workspace, "staff", &wrong_role),
        (&foreign, &beta, "approver", &hidden),
    ] {
        for path in [&policy, &revisions, &comparison] {
            assert_eq!(
                call(&app, path, Some(cookie), None).await,
                *refused,
                "{path}"
            );
        }
        assert_eq!(download(&app, &at(1, "export"), cookie).await.0, refused.0);
        let denied = json!({"workspaceId":workspace_id,"memberId":member,"requestId":"denied"});
        let mut review = denied.clone();
        review["decision"] = json!("approved");
        review["reason"] = json!("Ready.");
        let mut periodic_review = denied.clone();
        periodic_review["expectedRevision"] = json!(2);
        periodic_review["nextReviewOn"] = json!(next_year);
        periodic_review["note"] = json!("No change needed.");
        let owner = json!({"workspaceId":workspace_id,"memberId":member,"ownerMemberId":member});
        for (path, body) in [
            (&at(3, "submit"), denied.clone()),
            (&at(3, "review"), review),
            (&governance, owner),
            (&periodic, periodic_review),
            (&retire, denied),
        ] {
            assert_eq!(
                call(&app, path, Some(cookie), Some(body)).await,
                *refused,
                "{path}"
            );
        }
    }
    assert_eq!(
        download(&app, &at(3, "export"), &author).await.0,
        StatusCode::CONFLICT
    );

    // Owner and review interval are governed on the policy.
    let update = json!({"workspaceId":workspace,"memberId":"author","ownerMemberId":"approver","reviewIntervalMonths":12});
    let (status, governed) = call(&app, &governance, Some(&author), Some(update)).await;
    assert_eq!(status, StatusCode::OK, "{governed}");
    assert_eq!(governed["policy"]["ownerMemberId"], "approver");
    let invalid_owner =
        json!({"workspaceId":workspace,"memberId":"author","ownerMemberId":"staff"});
    assert_eq!(
        call(&app, &governance, Some(&author), Some(invalid_owner))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // Retirement takes every revision out of force and replays.
    let retirement = actor("approver", "retire");
    let (status, retired) = call(&app, &retire, Some(&approver), Some(retirement.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    assert!(retired["policy"]["inForceRevision"].is_null());
    assert_eq!(
        call(&app, &retire, Some(&approver), Some(retirement))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            &retire,
            Some(&approver),
            Some(actor("approver", "retire-again"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"policy_retired"}))
    );
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{scheduled_id}"),
            Some(&participant),
            None
        )
        .await,
        hidden
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policies_become_due_the_day_after_their_review_date_and_reviews_add_no_revision() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let elsewhere = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &elsewhere, "author", Role::Operator).await;
    let (status, created) = call(
        &app,
        POLICIES,
        Some(&author),
        Some(json!({"workspaceId":workspace,"memberId":"author",
        "requestId":"policy","title":"Backup policy","content":"Back up daily."})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let policy = format!("{POLICIES}/{id}");
    let (status, approved) = call(&app, &format!("{policy}/revisions/1/review"), Some(&approver), Some(json!({
        "workspaceId":workspace,"memberId":"approver","requestId":"approve","decision":"approved","reason":"Ready.",
        "effectiveFrom":utc_day(&pool, 0).await,"nextReviewOn":utc_day(&pool, 1).await}))).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let due = |pool: PgPool, offset: i32| {
        let workspace = workspace.clone();
        let id = id.clone();
        async move {
            sqlx::query("UPDATE program_policy_publications SET effective_from=(statement_timestamp() AT TIME ZONE 'UTC')::date - 400,
                         next_review_on=(statement_timestamp() AT TIME ZONE 'UTC')::date + $3 WHERE workspace_id=$1 AND policy_id=$2")
                .bind(&workspace).bind(id.parse::<i64>().unwrap()).bind(offset).execute(&pool).await.unwrap();
        }
    };
    due(pool.clone(), 0).await;
    let (status, listed) = call(&app, DUE, Some(&author), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["policies"], json!([]));
    due(pool.clone(), -1).await;
    let (_, listed) = call(&app, DUE, Some(&author), None).await;
    assert_eq!(listed["policies"][0]["id"], id.as_str());
    assert_eq!(listed["policies"][0]["reviewDue"], true);
    let (_, foreign_due) = call(&app, DUE, Some(&foreign), None).await;
    assert_eq!(foreign_due["policies"], json!([]));

    let review = json!({"workspaceId":workspace,"memberId":"approver","requestId":"yearly","expectedRevision":1,
        "nextReviewOn":utc_day(&pool, 365).await,"note":"No change needed."});
    let mut stale = review.clone();
    stale["expectedRevision"] = json!(2);
    assert_eq!(
        call(
            &app,
            &format!("{policy}/periodic-reviews"),
            Some(&approver),
            Some(stale)
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (status, reviewed) = call(
        &app,
        &format!("{policy}/periodic-reviews"),
        Some(&approver),
        Some(review.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["policy"]["currentRevision"], 1);
    assert_eq!(reviewed["policy"]["reviewDue"], false);
    assert_eq!(
        call(
            &app,
            &format!("{policy}/periodic-reviews"),
            Some(&approver),
            Some(review)
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, listed) = call(&app, DUE, Some(&author), None).await;
    assert_eq!(listed["policies"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn published_policies_from_before_governance_become_in_force_without_approval_data() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_policy_migration", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < 55)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO workspaces (id) VALUES ('legacy');
             INSERT INTO workspace_members (workspace_id,member_id,role) VALUES ('legacy','staff','participant');
             INSERT INTO program_policies (workspace_id,created_by_member_id,request_id) VALUES ('legacy','writer','legacy-policy');
             INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id)
                 SELECT 'legacy',id,1,'Legacy policy','Legacy text','writer' FROM program_policies WHERE workspace_id='legacy';
             INSERT INTO program_policy_reviews (workspace_id,policy_id,revision,decision,reason,reviewed_by_member_id,request_id,reviewed_at)
                 SELECT 'legacy',id,1,'approved','Approved','writer','review',statement_timestamp() - interval '40 days'
                 FROM program_policies WHERE workspace_id='legacy';
             INSERT INTO program_policy_publications (workspace_id,policy_id,revision,published_by_member_id,request_id,published_at)
                 SELECT 'legacy',id,1,'writer','publish',statement_timestamp() - interval '40 days'
                 FROM program_policies WHERE workspace_id='legacy';
             INSERT INTO policy_acknowledgement_assignments
                 (workspace_id,policy_id,revision,recipient_member_id,revision_digest,assigned_by_member_id,request_id)
                 SELECT 'legacy',id,1,'staff','sha256:' || repeat('0',64),'writer','grant' FROM program_policies WHERE workspace_id='legacy';",
        )
        .execute(&pool)
        .await
        .unwrap();
        full.run(&pool).await.unwrap();
        let row: (String, String, bool, bool, String, i64) = sqlx::query_as(
            "SELECT lifecycle.state::text,policy.owner_member_id,publication.approval_recorded,
                    publication.effective_from=((statement_timestamp() - interval '40 days') AT TIME ZONE 'UTC')::date,
                    (SELECT in_force_revision::text FROM program_policy_review_schedule WHERE workspace_id='legacy'),
                    (SELECT count(*) FROM policy_acknowledgement_assignments WHERE workspace_id='legacy' AND revision=1)
             FROM program_policy_revision_lifecycle lifecycle
             JOIN program_policies policy ON (policy.workspace_id,policy.id)=(lifecycle.workspace_id,lifecycle.policy_id)
             JOIN program_policy_publications publication
                 ON (publication.workspace_id,publication.policy_id,publication.revision)=(lifecycle.workspace_id,lifecycle.policy_id,lifecycle.revision)
             WHERE lifecycle.workspace_id='legacy'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "in_force".to_owned(),
                "writer".to_owned(),
                false,
                true,
                "1".to_owned(),
                1
            )
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policies_search_covers_older_pages_and_rejects_invalid_q() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;

    let mut oldest_id = String::new();
    for index in 0..31 {
        let title = if index == 0 {
            "Quantum Key Rotation Policy"
        } else {
            "Routine operational standard"
        };
        let (status, created) = call(
            &app,
            POLICIES,
            Some(&author),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "author",
                "requestId": format!("search-pol-{index}"),
                "title": title,
                "content": "Policy body text.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        if index == 0 {
            oldest_id = created["revision"]["policyId"].as_str().unwrap().to_owned();
        }
    }

    // Page 1 alone (30 newest) does not contain the oldest policy.
    let (status, page1) = call(&app, POLICIES, Some(&author), None).await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["policies"].as_array().unwrap().len(), 30);
    assert!(
        !page1["policies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == oldest_id)
    );

    // Server-side ?q= finds the policy from page 2 case-insensitively.
    let (status, matched) = call(
        &app,
        &format!("{POLICIES}?q=quantum%20key"),
        Some(&author),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{matched}");
    let items = matched["policies"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{matched}");
    assert_eq!(items[0]["id"], oldest_id);
    assert_eq!(matched["nextBefore"], Value::Null);

    // Oversized or NUL-bearing query is rejected with 400.
    let too_long = "a".repeat(161);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}?q={too_long}"),
        Some(&author),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}?q=bad%00text"),
        Some(&author),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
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
async fn policy_owner_changes_on_its_own_preserves_interval_and_records_revision_and_activity() {
    use crate::capabilities::Preset;

    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;
    let _carol = sign_in(&pool, &app, &workspace, "carol", Role::Operator).await;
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
    let participant = sign_in(&pool, &app, &workspace, "staff", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "foreign", Role::Operator).await;

    let (status, created) = call(
        &app,
        POLICIES,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-pol-1",
            "title": "Incident Response Policy",
            "content": "Respond to security incidents promptly.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();

    let (status, foreign_created) = call(
        &app,
        POLICIES,
        Some(&foreign),
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign",
            "requestId": "owner-pol-foreign",
            "title": "Foreign Policy",
            "content": "Foreign body.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_created}");
    let foreign_id = foreign_created["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();

    let owner_path = format!("{POLICIES}/{id}/owner");
    let gov_revisions_path = format!("{POLICIES}/{id}/governance/revisions");

    // Colleague sets a 6-month review interval while another viewer has the page open.
    let (status, set_interval) = call(
        &app,
        &format!("{POLICIES}/{id}/governance"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "ownerMemberId": "alice",
            "reviewIntervalMonths": 6,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{set_interval}");
    assert_eq!(set_interval["policy"]["reviewIntervalMonths"], 6);

    // Extra fields (such as an older reviewIntervalMonths) are refused by the owner endpoint.
    let (status, _) = call(
        &app,
        &owner_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-reject-extra",
            "ownerMemberId": "bob",
            "reviewIntervalMonths": 12,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Wrong roles are refused on POST .../owner (403); Reviewer and Participant cannot read governance revisions.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for (member, cookie) in [
        ("approver", &approver),
        ("reviewer", &reviewer),
        ("staff", &participant),
    ] {
        assert_eq!(
            call(
                &app,
                &owner_path,
                Some(cookie),
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "owner-refused",
                    "ownerMemberId": "bob",
                })),
            )
            .await,
            wrong_role
        );
    }
    for cookie in [&reviewer, &participant] {
        assert_eq!(
            call(&app, &gov_revisions_path, Some(cookie), None).await,
            wrong_role
        );
    }

    // Foreign workspace policy returns byte-identical 404 as a missing policy on both routes.
    let missing_post = call(
        &app,
        &format!("{POLICIES}/999999999/owner"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-missing",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    let foreign_post = call(
        &app,
        &format!("{POLICIES}/{foreign_id}/owner"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-foreign",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(
        missing_post,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(foreign_post, missing_post);

    let missing_get = call(
        &app,
        &format!("{POLICIES}/999999999/governance/revisions"),
        Some(&alice),
        None,
    )
    .await;
    let foreign_get = call(
        &app,
        &format!("{POLICIES}/{foreign_id}/governance/revisions"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(
        missing_get,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(foreign_get, missing_get);

    // Non-operator target owner is refused with 404.
    let (status, _) = call(
        &app,
        &owner_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-non-op",
            "ownerMemberId": "reviewer",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Changing only the owner preserves the 6-month interval, keeps document revision 1 intact,
    // writes a governance revision naming who made it, and records a policy_owner_changed Activity entry.
    let change_body = json!({
        "workspaceId": workspace,
        "memberId": "alice",
        "requestId": "owner-change-1",
        "ownerMemberId": "bob",
    });
    let (status, changed) = call(&app, &owner_path, Some(&alice), Some(change_body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{changed}");
    assert_eq!(changed["policy"]["ownerMemberId"], "bob");
    assert_eq!(changed["policy"]["reviewIntervalMonths"], 6);
    assert_eq!(changed["policy"]["currentRevision"], 1);

    // Governance revisions list records the owner change with actor, previous/new owner and kept interval.
    let (status, gov_revs) = call(&app, &gov_revisions_path, Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{gov_revs}");
    let revs = gov_revs["revisions"].as_array().unwrap();
    assert_eq!(revs.len(), 2, "{gov_revs}");
    assert_eq!(revs[0]["revision"], 2);
    assert_eq!(revs[0]["previousOwnerMemberId"], "alice");
    assert_eq!(revs[0]["ownerMemberId"], "bob");
    assert_eq!(revs[0]["previousReviewIntervalMonths"], 6);
    assert_eq!(revs[0]["reviewIntervalMonths"], 6);
    assert_eq!(revs[0]["changedByMemberId"], "alice");
    assert_eq!(revs[0]["changedBy"]["id"], "alice");
    assert_eq!(revs[0]["owner"]["id"], "bob");
    assert_eq!(revs[0]["previousOwner"]["id"], "alice");

    // Activity records policy_owner_changed naming the actor and policy.
    let (status, activity) = call(&app, "/api/workspace/activity", Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let owner_events: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "policy_owner_changed")
        .collect();
    assert_eq!(owner_events.len(), 1, "{activity}");
    assert_eq!(owner_events[0]["policyId"], id);
    assert_eq!(owner_events[0]["policyTitle"], "Incident Response Policy");
    assert_eq!(owner_events[0]["memberId"], "alice");

    // Exact retry replays 200 without adding a second governance revision or Activity entry.
    let (status, replayed) = call(&app, &owner_path, Some(&alice), Some(change_body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["policy"]["ownerMemberId"], "bob");
    assert_eq!(replayed["policy"]["reviewIntervalMonths"], 6);
    let (status, gov_revs_after) = call(&app, &gov_revisions_path, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gov_revs_after["revisions"].as_array().unwrap().len(), 2);
    let event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'policy_owner_changed'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(event_count, 1);

    // Reusing the same request ID for a different owner is refused with 409 request_id_reused.
    let (status, reused) = call(
        &app,
        &owner_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-change-1",
            "ownerMemberId": "carol",
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Setting the already-current owner with a fresh request ID is a 200 no-op.
    let (status, unchanged) = call(
        &app,
        &owner_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-unchanged",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    let (status, gov_revs_noop) = call(&app, &gov_revisions_path, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gov_revs_noop["revisions"].as_array().unwrap().len(), 2);

    // Retiring the policy refuses new owner changes with 409 policy_retired.
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{id}/retire"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "retire-owner-pol",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, retired_refused) = call(
        &app,
        &owner_path,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "owner-after-retire",
            "ownerMemberId": "carol",
        })),
    )
    .await;
    assert_eq!(
        (status, retired_refused),
        (StatusCode::CONFLICT, json!({"error": "policy_retired"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_interval_and_periodic_review_compute_next_review_on_without_clobbering_owner() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;

    let (status, created) = call(
        &app,
        POLICIES,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "create-interval-pol",
            "title": "Backup and recovery policy",
            "content": "Backups are tested every quarter."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let policy_path = format!("{POLICIES}/{id}");
    let today = utc_day(&pool, 0).await;

    // Approve and put in force today without a review interval or explicit nextReviewOn.
    let (status, _) = call(
        &app,
        &format!("{policy_path}/revisions/1/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "approve-interval-pol",
            "decision": "approved",
            "reason": "Ready for production.",
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Move owner to bob via /owner.
    let (status, owned) = call(
        &app,
        &format!("{policy_path}/owner"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "own-bob",
            "ownerMemberId": "bob"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owned}");
    assert_eq!(owned["policy"]["ownerMemberId"], "bob");
    assert!(owned["policy"]["nextReviewOn"].is_null());

    // Set reviewIntervalMonths to 6 WITHOUT sending ownerMemberId: keeps bob as owner
    // and computes nextReviewOn = effective_from + 6 months.
    let expected_six: String = sqlx::query_scalar(
        "SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + make_interval(months => 6))::date::text",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, updated_six) = call(
        &app,
        &format!("{policy_path}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 6
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_six}");
    assert_eq!(updated_six["policy"]["ownerMemberId"], "bob");
    assert_eq!(updated_six["policy"]["reviewIntervalMonths"], 6);
    assert_eq!(updated_six["policy"]["nextReviewOn"], expected_six);

    // Backdate effective_from by 200 days so the policy is overdue, then record a periodic review
    // omitting nextReviewOn so the server computes today + 6 months.
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = (statement_timestamp() AT TIME ZONE 'UTC')::date - 200
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, overdue_detail) = call(&app, &policy_path, Some(&alice), None).await;
    assert_eq!(overdue_detail["policy"]["reviewDue"], true);

    let review_body = json!({
        "workspaceId": workspace,
        "memberId": "bob",
        "requestId": "periodic-auto-1",
        "expectedRevision": 1,
        "note": "Reviewed backup procedure; no changes required."
    });
    let (status, reviewed) = call(
        &app,
        &format!("{policy_path}/periodic-reviews"),
        Some(&bob),
        Some(review_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["policy"]["nextReviewOn"], expected_six);
    assert_eq!(reviewed["policy"]["reviewDue"], false);

    // Exact retry replays 200; reusing the requestId with an explicit date conflicts.
    let (status, replayed) = call(
        &app,
        &format!("{policy_path}/periodic-reviews"),
        Some(&bob),
        Some(review_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    let (status, reused) = call(
        &app,
        &format!("{policy_path}/periodic-reviews"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "periodic-auto-1",
            "expectedRevision": 1,
            "nextReviewOn": utc_day(&pool, 400).await,
            "note": "Reviewed backup procedure; no changes required."
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Changing the interval to 12 moves nextReviewOn to today + 12 months.
    let expected_twelve: String = sqlx::query_scalar(
        "SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + make_interval(months => 12))::date::text",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, updated_twelve) = call(
        &app,
        &format!("{policy_path}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 12
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_twelve}");
    assert_eq!(updated_twelve["policy"]["nextReviewOn"], expected_twelve);

    // Clearing the interval works, and then omitting nextReviewOn on a periodic review returns 400.
    let (status, cleared) = call(
        &app,
        &format!("{policy_path}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["policy"]["reviewIntervalMonths"].is_null());
    let (status, _) = call(
        &app,
        &format!("{policy_path}/periodic-reviews"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "periodic-no-interval",
            "expectedRevision": 1,
            "note": "Needs an explicit date when interval is cleared."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scheduled_future_revision_can_be_rescheduled_while_in_force_revision_stays_locked() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;

    let (status, created) = call(
        &app,
        POLICIES,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "sched-create",
            "title": "Encryption policy",
            "content": "Data at rest uses AES-256."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let policy_path = format!("{POLICIES}/{id}");
    let day_30 = utc_day(&pool, 30).await;
    let day_10 = utc_day(&pool, 10).await;
    let today = utc_day(&pool, 0).await;

    let (status, approved) = call(
        &app,
        &format!("{policy_path}/revisions/1/review"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "sched-approve",
            "decision": "approved",
            "reason": "Scheduled for next month.",
            "effectiveFrom": day_30
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    assert_eq!(approved["revision"]["state"], "approved");
    assert_eq!(approved["revision"]["publication"]["effectiveFrom"], day_30);

    // Move the future-scheduled effective date earlier to +10 days.
    let reschedule = json!({
        "workspaceId": workspace,
        "memberId": "approver",
        "requestId": "sched-move-10",
        "effectiveFrom": day_10
    });
    let (status, moved) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&approver),
        Some(reschedule.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["revision"]["state"], "approved");
    assert_eq!(moved["revision"]["publication"]["effectiveFrom"], day_10);

    // Exact retry replays 200.
    let (status, replay) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&approver),
        Some(reschedule),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");

    // Reschedule to today -> takes effect immediately (in_force).
    let (status, now_in_force) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "sched-move-today",
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{now_in_force}");
    assert_eq!(now_in_force["revision"]["state"], "in_force");

    // Once in force, attempting to reschedule again is refused with 409 revision_already_published.
    let (status, locked) = call(
        &app,
        &format!("{policy_path}/revisions/1/publish"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "sched-after-in-force",
            "effectiveFrom": day_30
        })),
    )
    .await;
    assert_eq!(
        (status, locked),
        (
            StatusCode::CONFLICT,
            json!({"error": "revision_already_published"})
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unpublished_drafts_edit_in_place_without_change_class_and_diff_ignores_trailing_newline() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;

    let (status, created) = call(
        &app,
        POLICIES,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "inplace-create",
            "title": "Data handling policy",
            "content": "Classify all customer data."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let policy_path = format!("{POLICIES}/{id}");
    let revisions_path = format!("{policy_path}/revisions");

    // Edit revision 1 in place without bumping revision or specifying changeClass.
    let edit_body = json!({
        "workspaceId": workspace,
        "memberId": "author",
        "requestId": "inplace-edit-1",
        "expectedRevision": 1,
        "title": "Data handling policy",
        "content": "Classify all customer data and encrypt exports.",
        "inPlace": true
    });
    let (status, edited) = call(
        &app,
        &revisions_path,
        Some(&author),
        Some(edit_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["revision"]["revision"], 1);
    assert_eq!(
        edited["revision"]["content"],
        "Classify all customer data and encrypt exports."
    );
    assert!(edited["revision"]["change"].is_null());

    // Exact retry replays 200; different content with same requestId returns 409 request_id_reused.
    let (status, replay) = call(&app, &revisions_path, Some(&author), Some(edit_body)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    let (status, reused) = call(
        &app,
        &revisions_path,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "inplace-edit-1",
            "expectedRevision": 1,
            "title": "Data handling policy",
            "content": "Different text.",
            "inPlace": true
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Request changes on revision 1, then create revision 2 WITHOUT changeClass (nothing published yet).
    let (status, _) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "req-changes-1",
            "decision": "changes_requested",
            "reason": "Add retention period."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // In-place edit on a non-draft revision is refused with 409 revision_not_draft.
    let (status, not_draft) = call(
        &app,
        &revisions_path,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "inplace-non-draft",
            "expectedRevision": 1,
            "title": "Data handling policy",
            "content": "Cannot edit after review.",
            "inPlace": true
        })),
    )
    .await;
    assert_eq!(
        (status, not_draft),
        (StatusCode::CONFLICT, json!({"error": "revision_not_draft"}))
    );

    // Creating revision 2 before any publication succeeds with no changeClass.
    let (status, rev2) = call(
        &app,
        &revisions_path,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "rev2-pre-pub",
            "expectedRevision": 1,
            "title": "Data handling policy",
            "content": "Classify all customer data and encrypt exports.\n\nRetain logs for 365 days."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev2}");
    assert_eq!(rev2["revision"]["revision"], 2);
    assert!(rev2["revision"]["change"].is_null());

    // Comparison keeps the unchanged first paragraph as unchanged (no false removed+added pair).
    let (status, diff) = call(
        &app,
        &format!("{policy_path}/comparison?from=1&to=2"),
        Some(&author),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    assert_eq!(
        diff["changes"],
        json!([
            {"kind": "unchanged", "text": "Classify all customer data and encrypt exports."},
            {"kind": "added", "text": "\nRetain logs for 365 days."}
        ])
    );

    // List filters narrow by state, owner and review schedule.
    let (status, filtered) = call(
        &app,
        &format!("{POLICIES}?state=draft&owner=author&review=none"),
        Some(&author),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["policies"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["policies"][0]["id"], id);

    let (status, empty_filter) = call(
        &app,
        &format!("{POLICIES}?state=in_force"),
        Some(&author),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty_filter}");
    assert_eq!(empty_filter["policies"], json!([]));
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

    // Bob makes a second in-place edit (edit 2): both append-only rows are kept.
    let edit_2 = json!({
        "workspaceId": workspace,
        "memberId": "bob",
        "requestId": "bob-edit-2",
        "expectedRevision": 1,
        "title": "Change control policy",
        "content": "Edited V2 by Bob.",
        "inPlace": true
    });
    let (status, edited_2) = call(&app, &revisions_path, Some(&bob), Some(edit_2.clone())).await;
    assert_eq!(status, StatusCode::OK, "{edited_2}");
    assert_eq!(edited_2["revision"]["createdByMemberId"], "alice");
    assert_eq!(edited_2["revision"]["content"], "Edited V2 by Bob.");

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
    let today = utc_day(&pool, 0).await;
    let (status, alice_self) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "alice-approve-1",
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
            "decision": "approved",
            "reason": "Looks good.",
            "singleOperator": true,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, carol_ok) = call(
        &app,
        &format!("{revisions_path}/1/review"),
        Some(&carol),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "carol",
            "requestId": "carol-approve-1",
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

    let (status, bob_single) = call(
        &app,
        &format!("{revisions_path}/2/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "bob-single-op-2",
            "decision": "approved",
            "reason": "Single-operator approval after editing.",
            "singleOperator": true,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bob_single}");
    assert_eq!(bob_single["revision"]["review"]["singleOperator"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_date_explicit_always_wins_and_interval_computes_only_without_one() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;

    // Create a control so we can verify for_controls_on uses the exact same formula.
    let (status, control) = call(
        &app,
        CONTROLS,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "ctrl-586-2",
            "title": "Policy governance control",
            "objective": "Policies follow review schedules.",
            "scope": "Production",
            "ownerMemberId": "alice",
            "applicability": "applicable",
            "nextReviewOn": utc_day(&pool, 365).await
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let control_id_num = control_id.parse::<i64>().unwrap();
    let today = utc_day(&pool, 0).await;
    let day_90 = utc_day(&pool, 90).await;
    let day_200 = utc_day(&pool, 200).await;
    let today_date = chrono::NaiveDate::parse_from_str(&today, "%Y-%m-%d").unwrap();

    // Case 1: Explicit next review date with an interval set -> explicit date always wins.
    let (status, pol_a) = call(
        &app,
        POLICIES,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "pol-a-586-2",
            "title": "Explicit review date policy",
            "content": "Reviewed on an explicit date."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_a}");
    let pol_a_id = pol_a["revision"]["policyId"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol_a_id}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 12
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol_a_id}/controls"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "link-a-586-2",
            "controlIds": [control_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol_a_id}/revisions/1/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "approve-a-586-2",
            "decision": "approved",
            "reason": "Approved with explicit review date.",
            "effectiveFrom": today,
            "nextReviewOn": day_90
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, detail_a) = call(&app, &format!("{POLICIES}/{pol_a_id}"), Some(&alice), None).await;
    assert_eq!(detail_a["policy"]["nextReviewOn"], day_90);
    assert_eq!(
        detail_a["currentRevision"]["publication"]["nextReviewOn"],
        day_90
    );

    // Changing interval to 6 months still honours the explicit publication date.
    let (status, gov_a6) = call(
        &app,
        &format!("{POLICIES}/{pol_a_id}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 6
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gov_a6}");
    assert_eq!(gov_a6["policy"]["nextReviewOn"], day_90);

    // Case 2: No explicit date -> policy interval computes from effective date and tracks interval updates.
    let (status, pol_b) = call(
        &app,
        POLICIES,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "pol-b-586-2",
            "title": "Interval computed policy",
            "content": "Uses interval when no explicit date is given."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_b}");
    let pol_b_id = pol_b["revision"]["policyId"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol_b_id}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 6
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol_b_id}/controls"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "link-b-586-2",
            "controlIds": [control_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{pol_b_id}/revisions/1/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "approve-b-586-2",
            "decision": "approved",
            "reason": "Approved with interval-driven date.",
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let expected_six: String = sqlx::query_scalar(
        "SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + make_interval(months => 6))::date::text",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (_, detail_b6) = call(&app, &format!("{POLICIES}/{pol_b_id}"), Some(&alice), None).await;
    assert_eq!(detail_b6["policy"]["nextReviewOn"], expected_six);
    assert_eq!(
        detail_b6["currentRevision"]["publication"]["nextReviewOn"],
        expected_six
    );

    // Changing interval to 12 updates both view, revision, and for_controls_on to today + 12 months.
    let expected_twelve: String = sqlx::query_scalar(
        "SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + make_interval(months => 12))::date::text",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, gov_b12) = call(
        &app,
        &format!("{POLICIES}/{pol_b_id}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 12
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gov_b12}");
    assert_eq!(gov_b12["policy"]["nextReviewOn"], expected_twelve);
    let (_, detail_b12) = call(&app, &format!("{POLICIES}/{pol_b_id}"), Some(&alice), None).await;
    assert_eq!(
        detail_b12["currentRevision"]["publication"]["nextReviewOn"],
        expected_twelve
    );

    let mut conn = pool.acquire().await.unwrap();
    let standings_before_periodic =
        open_compliance_controls::control_register::policies::links::for_controls_on_for_test(
            &mut conn,
            &workspace,
            "alice",
            &[control_id_num],
            today_date,
            chrono::Utc::now() + chrono::Duration::days(1),
        )
        .await
        .unwrap();
    let linked_before = &standings_before_periodic[&control_id_num];
    let find_next = |rows: &[(String, Option<chrono::NaiveDate>, bool)], pid: &str| {
        rows.iter()
            .find(|(id, _, _)| id == pid)
            .and_then(|(_, d, _)| d.map(|day| day.to_string()))
    };
    assert_eq!(
        find_next(linked_before, &pol_a_id).as_deref(),
        Some(day_90.as_str())
    );
    assert_eq!(
        find_next(linked_before, &pol_b_id).as_deref(),
        Some(expected_twelve.as_str())
    );

    // Case 3: Periodic review with an explicit date -> explicit date wins even with interval set.
    let (status, periodic_explicit) = call(
        &app,
        &format!("{POLICIES}/{pol_b_id}/periodic-reviews"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "periodic-explicit-586-2",
            "expectedRevision": 1,
            "nextReviewOn": day_200,
            "note": "Reviewed with explicit follow-up date."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{periodic_explicit}");
    assert_eq!(periodic_explicit["policy"]["nextReviewOn"], day_200);

    // Changing interval to 3 months still preserves the periodic review's explicit date everywhere.
    let (status, gov_b3) = call(
        &app,
        &format!("{POLICIES}/{pol_b_id}/governance"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "reviewIntervalMonths": 3
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gov_b3}");
    assert_eq!(gov_b3["policy"]["nextReviewOn"], day_200);
    let (_, detail_b3) = call(&app, &format!("{POLICIES}/{pol_b_id}"), Some(&alice), None).await;
    assert_eq!(
        detail_b3["currentRevision"]["publication"]["nextReviewOn"],
        day_200
    );

    let standings_after_periodic =
        open_compliance_controls::control_register::policies::links::for_controls_on_for_test(
            &mut conn,
            &workspace,
            "alice",
            &[control_id_num],
            today_date,
            chrono::Utc::now() + chrono::Duration::days(1),
        )
        .await
        .unwrap();
    let linked_after = &standings_after_periodic[&control_id_num];
    assert_eq!(
        find_next(linked_after, &pol_b_id).as_deref(),
        Some(day_200.as_str())
    );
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn post_publication_revision_requires_change_class() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;

    let (status, created) = call(
        &app,
        POLICIES,
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "post-pub-create",
            "title": "Published policy",
            "content": "Initial published text."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let today = utc_day(&pool, 0).await;
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{id}/revisions/1/review"),
        Some(&approver),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "post-pub-approve",
            "decision": "approved",
            "reason": "Approved.",
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Omitting changeClass after a revision has been published is refused with 400.
    let (status, missing_class) = call(
        &app,
        &format!("{POLICIES}/{id}/revisions"),
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "post-pub-no-class",
            "expectedRevision": 1,
            "title": "Published policy",
            "content": "Updated text without changeClass."
        })),
    )
    .await;
    assert_eq!(
        (status, missing_class),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // Supplying changeClass: "material" succeeds.
    let (status, rev2) = call(
        &app,
        &format!("{POLICIES}/{id}/revisions"),
        Some(&author),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "author",
            "requestId": "post-pub-material",
            "expectedRevision": 1,
            "title": "Published policy",
            "content": "Updated text with material class.",
            "changeClass": "material"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev2}");
    assert_eq!(rev2["revision"]["revision"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_list_filters_state_in_force_and_draft_review_buckets_csv_validation_owners_and_paging()
 {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
    let next_year = utc_day(&pool, 365).await;

    // 1. Policy owned by bob: in_force rev 1 with overdue review date AND a newer draft rev 2.
    let (status, dual_created) = call(
        &app,
        POLICIES,
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "filter-dual",
            "title": "Dual state overdue policy",
            "content": "Rev 1 in force."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dual_created}");
    let dual_id = dual_created["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{dual_id}/revisions/1/review"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "filter-dual-approve",
            "decision": "approved",
            "reason": "In force.",
            "effectiveFrom": today,
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    sqlx::query(
        "UPDATE program_policy_publications
         SET effective_from = (statement_timestamp() AT TIME ZONE 'UTC')::date - 400,
             next_review_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 5
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&workspace)
    .bind(dual_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{dual_id}/revisions"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "filter-dual-rev2",
            "expectedRevision": 1,
            "title": "Dual state overdue policy",
            "content": "Rev 2 draft.",
            "changeClass": "material"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 2. Policy owned by alice: in_force with scheduled future review date.
    let (status, sched_created) = call(
        &app,
        POLICIES,
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "filter-sched",
            "title": "Scheduled review policy",
            "content": "In force with future review date."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sched_id = sched_created["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{sched_id}/revisions/1/review"),
        Some(&bob),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "bob",
            "requestId": "filter-sched-approve",
            "decision": "approved",
            "reason": "Scheduled.",
            "effectiveFrom": today,
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 3. Create 32 draft policies owned by alice (no review date) so bob's older policy falls onto page 2.
    let mut alice_draft_ids = Vec::new();
    for i in 0..32 {
        let (status, draft) = call(
            &app,
            POLICIES,
            Some(&alice),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "alice",
                "requestId": format!("filter-draft-{i}"),
                "title": format!("Draft standard {i:02}"),
                "content": "Draft body."
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{draft}");
        alice_draft_ids.push(draft["revision"]["policyId"].as_str().unwrap().to_owned());
    }

    let ids_of = |body: &Value| -> Vec<String> {
        body["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap().to_owned())
            .collect()
    };

    // Question 1: dual policy (rev 1 in_force + rev 2 draft) appears under BOTH ?state=in_force and ?state=draft.
    let (status, in_force_page) = call(
        &app,
        &format!("{POLICIES}?state=in_force"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{in_force_page}");
    let in_force_ids = ids_of(&in_force_page);
    assert!(in_force_ids.contains(&dual_id), "{in_force_page}");
    assert!(in_force_ids.contains(&sched_id), "{in_force_page}");
    assert_eq!(in_force_ids.len(), 2);

    let (status, draft_bob_page) = call(
        &app,
        &format!("{POLICIES}?state=draft&owner=bob"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{draft_bob_page}");
    assert_eq!(ids_of(&draft_bob_page), vec![dual_id.clone()]);

    let (status, both_bob_page) = call(
        &app,
        &format!("{POLICIES}?state=in_force,draft&owner=bob"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{both_bob_page}");
    assert_eq!(ids_of(&both_bob_page), vec![dual_id.clone()]);

    let (status, in_review_page) = call(
        &app,
        &format!("{POLICIES}?state=in_review"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&in_review_page), Vec::<String>::new());

    // Review bucket filters: overdue, scheduled, none, and multi-value CSV.
    let (status, overdue_page) = call(
        &app,
        &format!("{POLICIES}?review=overdue"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&overdue_page), vec![dual_id.clone()]);

    let (status, scheduled_page) = call(
        &app,
        &format!("{POLICIES}?review=scheduled"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&scheduled_page), vec![sched_id.clone()]);

    let (status, multi_review_page) = call(
        &app,
        &format!("{POLICIES}?review=overdue,scheduled"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let multi_review_ids = ids_of(&multi_review_page);
    assert_eq!(multi_review_ids.len(), 2);
    assert!(multi_review_ids.contains(&dual_id));
    assert!(multi_review_ids.contains(&sched_id));

    // Owners list on PolicyPage includes page-2 owner bob on page 1 AND on an empty search result.
    let (status, page_1) = call(&app, POLICIES, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    let owner_ids_p1: Vec<&str> = page_1["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert_eq!(owner_ids_p1, vec!["alice", "bob"]);

    let (status, empty_search) = call(
        &app,
        &format!("{POLICIES}?q=nonexistent-search-term"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty_search["policies"], json!([]));
    let owner_ids_empty: Vec<&str> = empty_search["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert_eq!(owner_ids_empty, vec!["alice", "bob"]);

    // Cursor pagination with filters (?state=draft&owner=alice&review=none).
    let (status, p1) = call(
        &app,
        &format!("{POLICIES}?state=draft&owner=alice&review=none"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p1}");
    let p1_ids = ids_of(&p1);
    assert_eq!(p1_ids.len(), 30);
    let cursor = p1["nextBefore"].as_str().expect("page 1 has cursor");

    let (status, p2) = call(
        &app,
        &format!("{POLICIES}?state=draft&owner=alice&review=none&before={cursor}"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p2}");
    let p2_ids = ids_of(&p2);
    assert_eq!(p2_ids.len(), 2);
    assert_eq!(p2["nextBefore"], Value::Null);
    let mut combined: Vec<String> = p1_ids.into_iter().chain(p2_ids).collect();
    combined.sort();
    combined.dedup();
    alice_draft_ids.sort();
    assert_eq!(combined, alice_draft_ids);

    // Malformed CSV queries are refused with 400.
    let too_many_owners = (1..=31)
        .map(|n| format!("m{n:02}"))
        .collect::<Vec<_>>()
        .join(",");
    for bad_query in [
        "state=bogus",
        "state=draft,",
        "state=,draft",
        "review=soon",
        "review=overdue,,none",
        "owner=BAD%20ID!",
        &format!("owner={too_many_owners}"),
    ] {
        let (status, bad) =
            call(&app, &format!("{POLICIES}?{bad_query}"), Some(&alice), None).await;
        assert_eq!(
            (status, bad),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "query {bad_query}"
        );
    }
}

struct InterleavedCreateReplayCase<'a> {
    workspace: &'a str,
    alice: &'a str,
    bob: &'a str,
    create_request_id: &'a str,
    edit_request_id: &'a str,
    title: &'a str,
    initial_content: &'a str,
    edited_content: &'a str,
    replay_content: &'a str,
}

async fn wait_for_blocked_pid(
    pool: &PgPool,
    blocker_pid: i32,
    query_pattern: &str,
    task: &tokio::task::JoinHandle<(StatusCode, Value)>,
    label: &str,
) -> i32 {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting_pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock'
                   AND query LIKE $2
                   AND $1 = ANY(pg_blocking_pids(pid))
                 LIMIT 1",
            )
            .bind(blocker_pid)
            .bind(query_pattern)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(pid) = waiting_pid {
                return pid;
            }
            assert!(
                !task.is_finished(),
                "{label} finished without waiting on blocker pid {blocker_pid}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {label} to block on pid {blocker_pid}"))
}

async fn run_interleaved_create_replay(
    pool: &PgPool,
    app: &Router,
    case: InterleavedCreateReplayCase<'_>,
) -> (StatusCode, Value, String) {
    let (status, created) = call(
        app,
        POLICIES,
        Some(case.alice),
        Some(json!({
            "workspaceId": case.workspace,
            "memberId": "alice",
            "requestId": case.create_request_id,
            "title": case.title,
            "content": case.initial_content
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let id_num = id.parse::<i64>().unwrap();
    let revisions_path = format!("{POLICIES}/{id}/revisions");

    // Hold FOR SHARE on revision 1 only so Bob's first in-place edit acquires FOR UPDATE on
    // `program_policies` and then pauses right before updating `program_policy_revisions`.
    let mut tx_pause = pool.begin().await.unwrap();
    let pause_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_pause)
        .await
        .unwrap();
    let locked: i32 = sqlx::query_scalar(
        "SELECT 1 FROM program_policy_revisions
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = 1
         FOR SHARE",
    )
    .bind(case.workspace)
    .bind(id_num)
    .fetch_one(&mut *tx_pause)
    .await
    .unwrap();
    assert_eq!(locked, 1);

    let edit_task = tokio::spawn({
        let app = app.clone();
        let path = revisions_path;
        let cookie = case.bob.to_owned();
        let body = json!({
            "workspaceId": case.workspace,
            "memberId": "bob",
            "requestId": case.edit_request_id,
            "expectedRevision": 1,
            "title": case.title,
            "content": case.edited_content,
            "inPlace": true
        });
        async move { call(&app, &path, Some(&cookie), Some(body)).await }
    });

    let revise_pid = wait_for_blocked_pid(
        pool,
        pause_pid,
        "%program_policy_revisions%",
        &edit_task,
        "first in-place edit",
    )
    .await;

    // While Bob holds FOR UPDATE on `program_policies` with `creation_digest` still NULL, start
    // Alice's creation replay so it must block on `program_policies` until Bob commits.
    let replay_task = tokio::spawn({
        let app = app.clone();
        let cookie = case.alice.to_owned();
        let body = json!({
            "workspaceId": case.workspace,
            "memberId": "alice",
            "requestId": case.create_request_id,
            "title": case.title,
            "content": case.replay_content
        });
        async move { call(&app, POLICIES, Some(&cookie), Some(body)).await }
    });

    wait_for_blocked_pid(
        pool,
        revise_pid,
        "%program_policies%",
        &replay_task,
        "create replay",
    )
    .await;

    tx_pause.rollback().await.unwrap();

    let (edit_status, edited) = tokio::time::timeout(std::time::Duration::from_secs(5), edit_task)
        .await
        .expect("in-place edit timed out after pause release")
        .unwrap();
    assert_eq!(edit_status, StatusCode::OK, "{edited}");
    assert_eq!(edited["revision"]["createdByMemberId"], "alice");
    assert_eq!(edited["revision"]["content"], case.edited_content);

    let (replay_status, replay_body) =
        tokio::time::timeout(std::time::Duration::from_secs(5), replay_task)
            .await
            .expect("create replay timed out after in-place edit commit")
            .unwrap();
    (replay_status, replay_body, id)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn create_replay_interleaved_with_first_in_place_edit_of_revision_one() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;

    let (exact_status, exact_body, exact_id) = run_interleaved_create_replay(
        &pool,
        &app,
        InterleavedCreateReplayCase {
            workspace: &workspace,
            alice: &alice,
            bob: &bob,
            create_request_id: "race-create-exact",
            edit_request_id: "race-edit-exact",
            title: "Incident response policy",
            initial_content: "Initial draft by Alice.",
            edited_content: "Edited in place by Bob.",
            replay_content: "Initial draft by Alice.",
        },
    )
    .await;

    let (conflict_status, conflict_body, _) = run_interleaved_create_replay(
        &pool,
        &app,
        InterleavedCreateReplayCase {
            workspace: &workspace,
            alice: &alice,
            bob: &bob,
            create_request_id: "race-create-conflict",
            edit_request_id: "race-edit-conflict",
            title: "Incident response policy",
            initial_content: "Second initial draft by Alice.",
            edited_content: "Second draft edited by Bob.",
            replay_content: "Second draft edited by Bob.",
        },
    )
    .await;

    assert_eq!(
        (exact_status, conflict_status, conflict_body),
        (
            StatusCode::OK,
            StatusCode::CONFLICT,
            json!({"error": "request_id_reused"})
        ),
        "exact replay body: {exact_body}"
    );
    assert_eq!(exact_body["revision"]["policyId"], exact_id);
    assert_eq!(exact_body["revision"]["revision"], 1);
    assert_eq!(exact_body["revision"]["createdByMemberId"], "alice");
    assert_eq!(exact_body["revision"]["editedByMemberIds"], json!(["bob"]));
    assert_eq!(exact_body["revision"]["content"], "Edited in place by Bob.");
}
