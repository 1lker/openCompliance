use super::*;

const URL_VAR: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

async fn database() -> PgPool {
    let pool = PgPool::connect(&std::env::var(URL_VAR).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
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

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn utc_day(pool: &PgPool, offset: i32) -> String {
    sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + $1)::text")
        .bind(offset)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Moves a review to the given UTC instant, as if it had been recorded then.
async fn backdate(pool: &PgPool, workspace: &str, review: &str, at: &str) {
    sqlx::query(
        "UPDATE program_control_reviews SET reviewed_at=$3::timestamptz
         WHERE workspace_id=$1 AND id=$2::bigint",
    )
    .bind(workspace)
    .bind(review)
    .bind(at)
    .execute(pool)
    .await
    .unwrap();
}

fn definition(owner: &str, title: &str, next_review_on: &str) -> Value {
    json!({
        "title":title,"objective":"Changes to production are approved by someone other than the author.",
        "scope":"Production releases","ownerMemberId":owner,"applicability":"applicable",
        "nextReviewOn":next_review_on
    })
}

async fn create_control(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    title: &str,
    next_review_on: &str,
) -> String {
    let mut body = definition(member, title, next_review_on);
    body["workspaceId"] = json!(workspace);
    body["memberId"] = json!(member);
    body["requestId"] = json!(format!("create-{title}").replace(' ', "-").to_lowercase());
    let (status, created) = call(app, CONTROLS, Some(cookie), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

fn review(workspace: &str, member: &str, request: &str, revision: i32, outcome: &str) -> Value {
    json!({
        "workspaceId":workspace,"memberId":member,"requestId":request,
        "expectedRevision":revision,"outcome":outcome,"note":"Walked through the release log with the owner."
    })
}

async fn revision_count(app: &Router, cookie: &str, control: &str) -> usize {
    let (status, page) = call(
        app,
        &format!("{CONTROLS}/{control}/revisions"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["revisions"].as_array().unwrap().len()
}

async fn my_overdue_controls(app: &Router, cookie: &str) -> Vec<String> {
    let (status, work) = call(app, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    work["groups"]["overdue"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "control_review")
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

async fn overview_overdue_reviews(app: &Router, cookie: &str) -> Vec<String> {
    let (status, body) = call(
        app,
        "/api/workspace/readiness/needs-attention",
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["groups"]["overdueReviews"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_annual_review_sets_the_next_review_a_year_on_and_is_overdue_the_day_after() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(
        &app,
        &owner,
        &workspace,
        "owner",
        "Release approval",
        "2031-01-15",
    )
    .await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let set =
        |months: Value| json!({"workspaceId":workspace,"memberId":"owner","intervalMonths":months});

    // Without an interval the control keeps its stored date and has no state.
    let (status, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["schedule"],
        json!({"intervalMonths":null,"dueOn":"2031-01-15","state":null,"revision":1})
    );
    assert_eq!(page["reviews"], json!([]));
    assert_eq!(
        put(&app, &interval, &owner, set(json!(0))).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, saved) = put(&app, &interval, &owner, set(json!(12))).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["schedule"]["intervalMonths"], 12);
    assert_eq!(saved["schedule"]["dueOn"], "2031-01-15");

    let (status, recorded) = call(
        &app,
        &reviews,
        Some(&owner),
        Some(review(
            &workspace,
            "owner",
            "annual",
            1,
            "confirmed_unchanged",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let id = recorded["review"]["id"].as_str().unwrap().to_owned();

    // Reviewed on 1 March: the next review is 1 March of the next year.
    backdate(&pool, &workspace, &id, "2026-03-01T09:00:00Z").await;
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["schedule"]["dueOn"], "2027-03-01");
    let (_, listed) = call(&app, CONTROLS, Some(&owner), None).await;
    assert_eq!(listed["controls"][0]["reviewDueOn"], "2027-03-01");
    assert_eq!(listed["controls"][0]["reviewIntervalMonths"], 12);

    // Due on the day itself; overdue the day after, in the owner's My work and in Overview.
    sqlx::query(
        "UPDATE program_control_reviews
         SET reviewed_at=(((statement_timestamp() AT TIME ZONE 'UTC')::date - interval '12 months')::date
                          + time '09:00') AT TIME ZONE 'UTC'
         WHERE workspace_id=$1 AND id=$2::bigint",
    )
    .bind(&workspace)
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["schedule"]["dueOn"], json!(utc_day(&pool, 0).await));
    assert_eq!(page["schedule"]["state"], "due");
    assert!(!my_overdue_controls(&app, &owner).await.contains(&control));
    assert!(
        !overview_overdue_reviews(&app, &owner)
            .await
            .contains(&control)
    );

    sqlx::query(
        "UPDATE program_control_reviews SET reviewed_at=reviewed_at - interval '1 day'
         WHERE workspace_id=$1 AND id=$2::bigint",
    )
    .bind(&workspace)
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["schedule"]["state"], "overdue");
    assert_eq!(
        my_overdue_controls(&app, &owner).await,
        vec![control.clone()]
    );
    assert_eq!(
        overview_overdue_reviews(&app, &owner).await,
        vec![control.clone()]
    );
    let (status, filtered) = call(
        &app,
        &format!("{CONTROLS}?owner=owner&review=overdue"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["controls"][0]["id"], json!(control));

    // A new review clears it.
    let (status, _) = call(
        &app,
        &reviews,
        Some(&owner),
        Some(review(
            &workspace,
            "owner",
            "annual-again",
            1,
            "confirmed_unchanged",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(my_overdue_controls(&app, &owner).await.is_empty());
    assert!(overview_overdue_reviews(&app, &owner).await.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn confirmed_unchanged_records_a_review_and_no_revision() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(
        &app,
        &owner,
        &workspace,
        "owner",
        "Access review",
        "2031-01-15",
    )
    .await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let body = review(&workspace, "owner", "confirm", 1, "confirmed_unchanged");

    let (status, recorded) = call(&app, &reviews, Some(&owner), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["review"]["outcome"], "confirmed_unchanged");
    assert_eq!(recorded["review"]["revision"], 1);
    assert_eq!(recorded["review"]["resultRevision"], Value::Null);
    assert_eq!(recorded["review"]["reviewedBy"]["id"], "owner");
    assert_eq!(revision_count(&app, &owner, &control).await, 1);

    // An exact retry returns the saved review; the same request ID with another note is refused.
    let (status, replay) = call(&app, &reviews, Some(&owner), Some(body.clone())).await;
    assert_eq!(
        (status, &replay["review"]),
        (StatusCode::OK, &recorded["review"])
    );
    let mut changed = body;
    changed["note"] = json!("Another note.");
    assert_eq!(
        call(&app, &reviews, Some(&owner), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(revision_count(&app, &owner, &control).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_operators_review_a_current_revision_of_their_own_workspace() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "staff", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &other, "owner", Role::Operator).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Backups", "2031-01-15").await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let refused = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));

    for (cookie, member) in [
        (&reviewer, "reviewer"),
        (&tester, "tester"),
        (&participant, "staff"),
    ] {
        let body = review(&workspace, member, "attempt", 1, "confirmed_unchanged");
        assert_eq!(
            call(&app, &reviews, Some(cookie), Some(body)).await,
            refused
        );
        assert_eq!(call(&app, &reviews, Some(cookie), None).await, refused);
        let set = json!({"workspaceId":workspace,"memberId":member,"intervalMonths":12});
        assert_eq!(put(&app, &interval, cookie, set).await, refused);
    }

    // Another workspace's control reads exactly like a missing one.
    let missing = format!("{CONTROLS}/999999999/reviews");
    let foreign_review = review(&other, "owner", "foreign", 1, "confirmed_unchanged");
    let absent = call(&app, &missing, Some(&foreign), Some(foreign_review.clone())).await;
    assert_eq!(absent.0, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&app, &reviews, Some(&foreign), Some(foreign_review)).await,
        absent
    );
    assert_eq!(
        call(&app, &reviews, Some(&foreign), None).await,
        call(&app, &missing, Some(&foreign), None).await
    );
    let set = json!({"workspaceId":other,"memberId":"owner","intervalMonths":12});
    assert_eq!(put(&app, &interval, &foreign, set).await, absent);

    // A review of a revision that is no longer current is refused.
    let mut edit = definition("owner", "Backups and restores", "2031-01-15");
    edit["workspaceId"] = json!(workspace);
    edit["memberId"] = json!("owner");
    edit["requestId"] = json!("edit");
    edit["expectedRevision"] = json!(1);
    let (status, revised) = call(
        &app,
        &format!("{CONTROLS}/{control}/revisions"),
        Some(&owner),
        Some(edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(
        call(
            &app,
            &reviews,
            Some(&owner),
            Some(review(
                &workspace,
                "owner",
                "stale",
                1,
                "confirmed_unchanged"
            ))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_edit_is_not_a_review_and_each_outcome_records_what_it_made() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "deputy", Role::Operator).await;
    let past = utc_day(&pool, -3).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Vendor access", &past).await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let revisions = format!("{CONTROLS}/{control}/revisions");
    let set = json!({"workspaceId":workspace,"memberId":"owner","intervalMonths":6});
    assert_eq!(
        put(
            &app,
            &format!("{CONTROLS}/{control}/review-interval"),
            &owner,
            set
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        my_overdue_controls(&app, &owner).await,
        vec![control.clone()]
    );

    // Acceptance 4: an edit makes a revision, not a review, and leaves the review overdue.
    let mut edit = definition("owner", "Vendor access reviews", &past);
    edit["workspaceId"] = json!(workspace);
    edit["memberId"] = json!("owner");
    edit["requestId"] = json!("edit");
    edit["expectedRevision"] = json!(1);
    assert_eq!(
        call(&app, &revisions, Some(&owner), Some(edit)).await.0,
        StatusCode::CREATED
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"], json!([]));
    assert_eq!(page["schedule"]["state"], "overdue");
    assert_eq!(page["schedule"]["revision"], 2);

    // "Changed" records the new definition as the next revision and names it.
    let mut changed = review(&workspace, "owner", "changed", 2, "changed");
    changed["definition"] = definition("deputy", "Vendor access reviews", &past);
    let (status, recorded) = call(&app, &reviews, Some(&owner), Some(changed.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["review"]["revision"], 2);
    assert_eq!(recorded["review"]["resultRevision"], 3);
    assert_eq!(recorded["schedule"]["revision"], 3);
    assert_eq!(recorded["schedule"]["dueOn"], json!(sqlx::query_scalar::<_, String>(
        "SELECT (((statement_timestamp() AT TIME ZONE 'UTC')::date + interval '6 months')::date)::text"
    ).fetch_one(&pool).await.unwrap()));
    assert!(my_overdue_controls(&app, &owner).await.is_empty());
    let (status, replay) = call(&app, &reviews, Some(&owner), Some(changed)).await;
    assert_eq!(
        (status, &replay["review"]),
        (StatusCode::OK, &recorded["review"])
    );
    let (_, history) = call(&app, &revisions, Some(&owner), None).await;
    assert_eq!(history["revisions"][0]["ownerMemberId"], "deputy");
    let mut unchanged = review(&workspace, "owner", "unchanged", 3, "changed");
    unchanged["definition"] = definition("deputy", "Vendor access reviews", &past);
    assert_eq!(
        call(&app, &reviews, Some(&owner), Some(unchanged)).await,
        (StatusCode::CONFLICT, json!({"error":"control_unchanged"}))
    );

    // "Needs work" opens a remediation task named after the control.
    let mut needs_work = review(&workspace, "owner", "needs-work", 3, "needs_work");
    assert_eq!(
        call(&app, &reviews, Some(&owner), Some(needs_work.clone()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    needs_work["remediation"] = json!({"ownerMemberId":"deputy","severity":"medium"});
    let (status, flagged) = call(&app, &reviews, Some(&owner), Some(needs_work)).await;
    assert_eq!(status, StatusCode::CREATED, "{flagged}");
    let flagged_id = flagged["review"]["id"].as_str().unwrap().to_owned();
    assert!(
        flagged["review"]["remediationTaskId"].is_string(),
        "{flagged}"
    );
    let task = flagged["review"]["remediationTaskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, tasks) = call(
        &app,
        &format!("/api/remediations?sourceKind=control_review&sourceId={flagged_id}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    assert_eq!(tasks["tasks"][0]["id"], json!(task));
    assert_eq!(tasks["tasks"][0]["title"], "Vendor access reviews");
    assert_eq!(tasks["tasks"][0]["owner"]["id"], "deputy");
    assert_eq!(tasks["tasks"][0]["status"], "open");
    assert_eq!(revision_count(&app, &owner, &control).await, 3);

    // "Not applicable" records the exclusion with the note as its reason.
    let not_applicable = review(&workspace, "owner", "retired", 3, "not_applicable");
    let (status, excluded) = call(&app, &reviews, Some(&owner), Some(not_applicable)).await;
    assert_eq!(status, StatusCode::CREATED, "{excluded}");
    assert_eq!(excluded["review"]["resultRevision"], 4);
    let (_, history) = call(&app, &revisions, Some(&owner), None).await;
    assert_eq!(history["revisions"][0]["applicability"], "excluded");
    assert_eq!(
        history["revisions"][0]["applicabilityRationale"],
        "Walked through the release log with the owner."
    );
    assert_eq!(
        call(
            &app,
            &reviews,
            Some(&owner),
            Some(review(&workspace, "owner", "again", 4, "not_applicable"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"control_excluded"}))
    );

    // Acceptance 6: the history reads newest first with reviewer, outcome and revision.
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    let outcomes: Vec<_> = page["reviews"]
        .as_array()
        .unwrap()
        .iter()
        .map(|review| {
            (
                review["outcome"].as_str().unwrap(),
                review["revision"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [("not_applicable", 3), ("needs_work", 3), ("changed", 2)]
    );
    assert!(
        page["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .all(|review| review["reviewedBy"]["id"] == "owner")
    );
}
