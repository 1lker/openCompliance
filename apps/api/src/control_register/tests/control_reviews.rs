use super::*;

const URL_VAR: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env(URL_VAR).await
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

    // Without an interval the control keeps its stored date; it is not due soon yet.
    let (status, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["schedule"]["intervalMonths"], Value::Null);
    assert_eq!(page["schedule"]["dueOn"], "2031-01-15");
    assert_eq!(page["schedule"]["state"], Value::Null);
    assert_eq!(page["schedule"]["revision"], 1);
    assert_eq!(page["reviews"], json!([]));
    assert_eq!(
        put(&app, &interval, &owner, set(json!(0))).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, saved) = put(&app, &interval, &owner, set(json!(12))).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["schedule"]["intervalMonths"], 12);
    assert_eq!(saved["schedule"]["dueOn"], "2031-01-15");
    assert_eq!(saved["schedule"]["revision"], 2);

    let (status, recorded) = call(
        &app,
        &reviews,
        Some(&owner),
        Some(review(
            &workspace,
            "owner",
            "annual",
            2,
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

    // Due on the day itself; overdue the day after, in the owner's My work and in Overview. A
    // year before 29 February has no 29 February, so on that day nothing annual falls due: the
    // review a year back falls due on the 28th, a day overdue.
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
    let due_on: String = sqlx::query_scalar(
        "SELECT ((((statement_timestamp() AT TIME ZONE 'UTC')::date - interval '12 months')::date
                  + interval '12 months')::date)::text",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let today = utc_day(&pool, 0).await;
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["schedule"]["dueOn"], json!(due_on));
    if due_on == today {
        assert_eq!(page["schedule"]["state"], "due");
        assert!(!my_overdue_controls(&app, &owner).await.contains(&control));
        assert!(
            !overview_overdue_reviews(&app, &owner)
                .await
                .contains(&control)
        );
    }

    // A review a year and a day back is overdue whatever the calendar: subtracting a day and then
    // a year never lands later than a year before yesterday.
    sqlx::query(
        "UPDATE program_control_reviews
         SET reviewed_at=(((statement_timestamp() AT TIME ZONE 'UTC')::date - 1 - interval '12 months')::date
                          + time '09:00') AT TIME ZONE 'UTC'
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
            2,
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
    edit["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &revisions, Some(&owner), Some(edit)).await.0,
        StatusCode::CREATED
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"], json!([]));
    assert_eq!(page["schedule"]["state"], "overdue");
    assert_eq!(page["schedule"]["revision"], 3);

    // "Changed" records the new definition as the next revision and names it.
    let mut changed = review(&workspace, "owner", "changed", 3, "changed");
    changed["definition"] = definition("deputy", "Vendor access reviews", &past);
    let (status, recorded) = call(&app, &reviews, Some(&owner), Some(changed.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["review"]["revision"], 3);
    assert_eq!(recorded["review"]["resultRevision"], 4);
    assert_eq!(recorded["schedule"]["revision"], 4);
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
    let mut unchanged = review(&workspace, "owner", "unchanged", 4, "changed");
    unchanged["definition"] = definition("deputy", "Vendor access reviews", &past);
    assert_eq!(
        call(&app, &reviews, Some(&owner), Some(unchanged)).await,
        (StatusCode::CONFLICT, json!({"error":"control_unchanged"}))
    );

    // "Needs work" opens a remediation task named after the control.
    let mut needs_work = review(&workspace, "owner", "needs-work", 4, "needs_work");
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
    assert_eq!(revision_count(&app, &owner, &control).await, 4);

    // "Not applicable" records the exclusion with the note as its reason.
    let not_applicable = review(&workspace, "owner", "retired", 4, "not_applicable");
    let (status, excluded) = call(&app, &reviews, Some(&owner), Some(not_applicable)).await;
    assert_eq!(status, StatusCode::CREATED, "{excluded}");
    assert_eq!(excluded["review"]["resultRevision"], 5);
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
            Some(review(&workspace, "owner", "again", 5, "not_applicable"))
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
        [("not_applicable", 4), ("needs_work", 4), ("changed", 3)]
    );
    assert!(
        page["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .all(|review| review["reviewedBy"]["id"] == "owner")
    );
}

fn interval_body(workspace: &str, member: &str, months: Value) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"intervalMonths":months})
}

async fn record_review(app: &Router, cookie: &str, control: &str, body: Value) -> Value {
    let (status, recorded) = call(
        app,
        &format!("{CONTROLS}/{control}/reviews"),
        Some(cookie),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    recorded
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_interval_puts_a_next_review_past_the_last_day_of_the_date_range() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(
        &app,
        &owner,
        &workspace,
        "owner",
        "Key rotation",
        "2031-01-15",
    )
    .await;
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let too_long = (
        StatusCode::BAD_REQUEST,
        json!({"error":"review_interval_too_long"}),
    );

    // An interval that would carry a review recorded today past 31 December 9999 is refused.
    assert_eq!(
        put(
            &app,
            &interval,
            &owner,
            interval_body(&workspace, "owner", json!(100_000))
        )
        .await,
        too_long
    );
    let (_, page) = call(
        &app,
        &format!("{CONTROLS}/{control}/reviews"),
        Some(&owner),
        None,
    )
    .await;
    let max = page["schedule"]["intervalMonthsMax"].as_i64().unwrap();
    assert!(max > 0, "{page}");
    assert_eq!(
        put(
            &app,
            &interval,
            &owner,
            interval_body(&workspace, "owner", json!(max + 1))
        )
        .await,
        too_long
    );

    // The longest interval allowed today keeps a review recorded today within the range.
    let (status, saved) = put(
        &app,
        &interval,
        &owner,
        interval_body(&workspace, "owner", json!(max)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let recorded = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "longest", 2, "confirmed_unchanged"),
    )
    .await;
    let due_on = recorded["schedule"]["dueOn"].as_str().unwrap().to_owned();
    assert!(
        due_on.len() == 10 && due_on.as_str() <= "9999-12-31",
        "{recorded}"
    );
    let (_, listed) = call(&app, CONTROLS, Some(&owner), None).await;
    assert_eq!(listed["controls"][0]["reviewDueOn"], json!(due_on));

    // The database holds the same bound for any writer: an interval written past it is refused
    // once a review would fall due after the range.
    let direct = sqlx::query(
        "UPDATE program_control_revisions
         SET definition = jsonb_set(definition, '{reviewIntervalMonths}', to_jsonb($3::integer))
         WHERE workspace_id=$1 AND control_id=$2::bigint AND revision=2",
    )
    .bind(&workspace)
    .bind(&control)
    .bind(i32::try_from(max + 12).unwrap())
    .execute(&pool)
    .await;
    assert!(
        direct.is_err(),
        "the interval moved the next review past the range"
    );

    let unreviewed = create_control(
        &app,
        &owner,
        &workspace,
        "owner",
        "Firewall rules",
        "2031-01-15",
    )
    .await;
    sqlx::query(
        "UPDATE program_controls SET review_interval_months=$3
         WHERE workspace_id=$1 AND id=$2::bigint",
    )
    .bind(&workspace)
    .bind(&unreviewed)
    .bind(i32::try_from(max + 1).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{unreviewed}/reviews"),
            Some(&owner),
            Some(review(
                &workspace,
                "owner",
                "past-range",
                1,
                "confirmed_unchanged"
            )),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"review_interval_too_long"})
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_needs_work_item_links_to_its_control_and_closes_by_decision() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let deputy = sign_in(&pool, &app, &workspace, "deputy", Role::Operator).await;
    let control = create_control(
        &app,
        &owner,
        &workspace,
        "owner",
        "Release approval",
        "2031-01-15",
    )
    .await;
    let mut needs_work = review(&workspace, "owner", "needs-work", 1, "needs_work");
    needs_work["remediation"] = json!({"ownerMemberId":"deputy","severity":"medium"});
    let flagged = record_review(&app, &owner, &control, needs_work).await;
    let review_id = flagged["review"]["id"].as_str().unwrap().to_owned();
    let task = flagged["review"]["remediationTaskId"]
        .as_str()
        .unwrap()
        .to_owned();

    // The fix owner's My work opens the control the review belongs to.
    let (status, work) = call(&app, "/api/my-work", Some(&deputy), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let item = [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .iter()
    .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
    .find(|item| item["kind"] == "remediation_task" && item["id"] == json!(task))
    .unwrap_or_else(|| panic!("{work}"));
    assert_eq!(item["parentId"], json!(control), "{item}");
    assert_eq!(item["revision"], 1, "{item}");
    assert_eq!(item["checkId"], Value::Null, "{item}");

    // Overdue, Overview names the control too.
    sqlx::query(
        "UPDATE remediation_tasks
         SET due_on=(statement_timestamp() AT TIME ZONE 'UTC')::date - 1,
             default_due_on=(statement_timestamp() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id=$1 AND id=$2::bigint",
    )
    .bind(&workspace)
    .bind(&task)
    .execute(&pool)
    .await
    .unwrap();
    let (status, attention) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let row = attention["groups"]["overdueRemediations"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == json!(task))
        .cloned()
        .unwrap_or_else(|| panic!("{attention}"));
    assert_eq!(row["controlId"], json!(control), "{row}");
    assert_eq!(row["sourceKind"], "control_review", "{row}");

    // The item changes owner and closes by an operator's decision, never by a fix document; the
    // review opens no second item.
    let (status, reassigned) = call(
        &app,
        "/api/remediations",
        Some(&owner),
        Some(json!({
            "workspaceId":workspace,"memberId":"owner","requestId":"reassign",
            "sourceKind":"control_review","sourceId":review_id,"ownerMemberId":"owner","severity":"medium"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["id"], json!(task));
    assert_eq!(reassigned["owner"]["id"], "owner");
    assert_eq!(
        call(
            &app,
            &format!("/api/remediations/{task}/fix"),
            Some(&owner),
            Some(json!({"workspaceId":workspace,"memberId":"owner","documentId":"1","documentVersion":1})),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"remediation_not_eligible"})
        )
    );
    let (status, closed) = call(
        &app,
        &format!("/api/remediations/{task}/close"),
        Some(&owner),
        Some(json!({"workspaceId":workspace,"memberId":"owner","note":"Second approver added to the release job."})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "verified");
    assert_eq!(closed["closedBy"], "decision");
    assert_eq!(
        call(
            &app,
            "/api/remediations",
            Some(&owner),
            Some(json!({
                "workspaceId":workspace,"memberId":"owner","requestId":"reopen",
                "sourceKind":"control_review","sourceId":review_id,"ownerMemberId":"owner","severity":"medium"
            })),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"remediation_not_eligible"})
        )
    );
    let (_, work) = call(&app, "/api/my-work", Some(&owner), None).await;
    assert!(
        [
            "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate"
        ]
        .iter()
        .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
        .all(|item| !(item["kind"] == "remediation_task" && item["id"] == json!(task))),
        "{work}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn not_applicable_keeps_an_evidence_assignee_who_left() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "alex", Role::Operator).await;
    let mut body = definition("owner", "Quarterly access review", "2031-01-15");
    body["evidenceCadence"] = json!("periodic_manual");
    body["evidenceInterval"] = json!("quarterly");
    body["evidenceAssigneeMemberId"] = json!("alex");
    body["workspaceId"] = json!(workspace);
    body["memberId"] = json!("owner");
    body["requestId"] = json!("create-quarterly");
    let (status, created) = call(&app, CONTROLS, Some(&owner), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE workspace_members SET role='participant' WHERE workspace_id=$1 AND member_id='alex'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let excluded = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "retire", 1, "not_applicable"),
    )
    .await;
    assert_eq!(excluded["review"]["resultRevision"], 2);
    let (_, history) = call(
        &app,
        &format!("{CONTROLS}/{control}/revisions"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(history["revisions"][0]["applicability"], "excluded");
    assert_eq!(history["revisions"][0]["evidenceAssigneeMemberId"], "alex");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn history_keeps_the_next_review_each_revision_recorded() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Backups", "2031-01-15").await;
    let mut edit = definition("owner", "Backups", "2031-06-15");
    edit["workspaceId"] = json!(workspace);
    edit["memberId"] = json!("owner");
    edit["requestId"] = json!("move-review");
    edit["expectedRevision"] = json!(1);
    let revisions = format!("{CONTROLS}/{control}/revisions");
    assert_eq!(
        call(&app, &revisions, Some(&owner), Some(edit)).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        put(
            &app,
            &format!("{CONTROLS}/{control}/review-interval"),
            &owner,
            interval_body(&workspace, "owner", json!(12))
        )
        .await
        .0,
        StatusCode::OK
    );
    let recorded = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "annual", 3, "confirmed_unchanged"),
    )
    .await;
    let due_on = recorded["schedule"]["dueOn"].clone();

    let (status, history) = call(&app, &revisions, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["revisions"][0]["revision"], 3);
    assert_eq!(history["revisions"][0]["reviewDueOn"], due_on);
    assert_eq!(history["revisions"][0]["reviewIntervalMonths"], 12);
    assert_eq!(
        history["revisions"][0]["changes"],
        json!([{"field": "review_interval_months", "before": null, "after": 12}])
    );
    assert_eq!(history["revisions"][1]["revision"], 2);
    assert_eq!(history["revisions"][1]["nextReviewOn"], "2031-06-15");
    assert_eq!(history["revisions"][1]["reviewDueOn"], "2031-06-15");
    assert_eq!(history["revisions"][1]["reviewIntervalMonths"], Value::Null);
    assert_eq!(history["revisions"][2]["revision"], 1);
    assert_eq!(history["revisions"][2]["nextReviewOn"], "2031-01-15");
    assert_eq!(history["revisions"][2]["reviewDueOn"], "2031-01-15");
    assert_eq!(history["revisions"][2]["reviewIntervalMonths"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_view_reads_one_review_state_with_or_without_an_interval() {
    let pool = database().await;
    let app = router(&pool).layer(axum::Extension(crate::config::DueSoonWindow::of(14)));
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let schedule = |control: String| {
        let app = app.clone();
        let owner = owner.clone();
        async move {
            let (status, page) = call(
                &app,
                &format!("{CONTROLS}/{control}/reviews"),
                Some(&owner),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{page}");
            page["schedule"].clone()
        }
    };

    // Without an interval, the stored date gives the same state as My work and Overview.
    let past = utc_day(&pool, -3).await;
    let overdue = create_control(&app, &owner, &workspace, "owner", "Change review", &past).await;
    assert_eq!(schedule(overdue.clone()).await["state"], "overdue");
    assert_eq!(
        my_overdue_controls(&app, &owner).await,
        vec![overdue.clone()]
    );
    assert_eq!(
        overview_overdue_reviews(&app, &owner).await,
        vec![overdue.clone()]
    );
    let today = utc_day(&pool, 0).await;
    let due = create_control(&app, &owner, &workspace, "owner", "Log review", &today).await;
    assert_eq!(schedule(due).await["state"], "due");
    let soon = utc_day(&pool, 3).await;
    let due_soon = create_control(&app, &owner, &workspace, "owner", "Patch review", &soon).await;
    assert_eq!(schedule(due_soon.clone()).await["state"], "due_soon");
    let later = utc_day(&pool, 60).await;
    let upcoming = create_control(&app, &owner, &workspace, "owner", "Vendor review", &later).await;
    assert_eq!(schedule(upcoming).await["state"], Value::Null);

    // Removing an interval returns the control to the date it stores.
    let interval = format!("{CONTROLS}/{due_soon}/review-interval");
    let (status, saved) = put(
        &app,
        &interval,
        &owner,
        interval_body(&workspace, "owner", json!(1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    record_review(
        &app,
        &owner,
        &due_soon,
        review(&workspace, "owner", "monthly", 2, "confirmed_unchanged"),
    )
    .await;
    assert_ne!(schedule(due_soon.clone()).await["dueOn"], json!(soon));
    let (status, cleared) = put(
        &app,
        &interval,
        &owner,
        interval_body(&workspace, "owner", Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["schedule"]["intervalMonths"], Value::Null);
    assert_eq!(cleared["schedule"]["dueOn"], json!(soon));
    assert_eq!(cleared["schedule"]["state"], "due_soon");
}

/// The My work items of the member that are control reviews, in any group.
async fn my_control_reviews(app: &Router, cookie: &str) -> Vec<String> {
    let (status, work) = call(app, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().into_iter().flatten())
        .filter(|item| item["kind"] == "control_review")
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

async fn registered_with_review_state(app: &Router, cookie: &str, state: &str) -> Vec<String> {
    let (status, listed) = call(
        app,
        &format!("{CONTROLS}?review={state}"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    listed["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| control["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_review_sets_or_clears_the_next_review_of_a_control_without_an_interval() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let past = utc_day(&pool, -30).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Change review", &past).await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let read = || async {
        let (status, page) = call(&app, &reviews, Some(&owner), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page["schedule"].clone()
    };
    let listed_control = || async {
        let (_, listed) = call(&app, CONTROLS, Some(&owner), None).await;
        listed["controls"][0].clone()
    };
    assert_eq!(read().await["state"], "overdue");
    assert_eq!(
        my_overdue_controls(&app, &owner).await,
        vec![control.clone()]
    );

    // A review that says nothing about the date keeps the date the control reads.
    let kept = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "kept", 1, "confirmed_unchanged"),
    )
    .await;
    assert_eq!(kept["schedule"]["dueOn"], json!(past));
    assert_eq!(kept["schedule"]["state"], "overdue");

    // A date in the review sets the next review: every view reads it, and no revision is made.
    let later = utc_day(&pool, 90).await;
    let mut set = review(&workspace, "owner", "set", 1, "confirmed_unchanged");
    set["nextReviewOn"] = json!(later);
    let recorded = record_review(&app, &owner, &control, set.clone()).await;
    assert_eq!(recorded["schedule"]["dueOn"], json!(later));
    assert_eq!(recorded["schedule"]["state"], Value::Null);
    assert_eq!(read().await["dueOn"], json!(later));
    let listed = listed_control().await;
    assert_eq!(listed["reviewDueOn"], json!(later));
    assert_eq!(listed["nextReviewOn"], json!(past));
    assert!(my_overdue_controls(&app, &owner).await.is_empty());
    assert!(overview_overdue_reviews(&app, &owner).await.is_empty());
    assert_eq!(
        registered_with_review_state(&app, &owner, "upcoming").await,
        vec![control.clone()]
    );
    assert_eq!(revision_count(&app, &owner, &control).await, 1);

    // An exact retry returns the saved review; the same request ID with another date is refused.
    let (status, replay) = call(&app, &reviews, Some(&owner), Some(set.clone())).await;
    assert_eq!(
        (status, &replay["review"]),
        (StatusCode::OK, &recorded["review"])
    );
    let mut moved = set;
    moved["nextReviewOn"] = json!(utc_day(&pool, 120).await);
    assert_eq!(
        call(&app, &reviews, Some(&owner), Some(moved)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    // A later review that leaves the date out keeps the date an earlier review set.
    let silent = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "bare", 1, "confirmed_unchanged"),
    )
    .await;
    assert_eq!(silent["schedule"]["dueOn"], json!(later));
    assert_eq!(listed_control().await["reviewDueOn"], json!(later));

    // Leaving the date empty clears it: the control has no next review, and no view lists it.
    let mut clear = review(&workspace, "owner", "clear", 1, "confirmed_unchanged");
    clear["nextReviewOn"] = Value::Null;
    let cleared = record_review(&app, &owner, &control, clear).await;
    assert_eq!(cleared["schedule"]["dueOn"], Value::Null);
    assert_eq!(cleared["schedule"]["state"], Value::Null);
    let listed = listed_control().await;
    assert_eq!(listed["reviewDueOn"], Value::Null);
    assert_eq!(listed["nextReviewOn"], json!(past));
    assert!(my_control_reviews(&app, &owner).await.is_empty());
    assert!(overview_overdue_reviews(&app, &owner).await.is_empty());
    for state in ["overdue", "due_today", "due_soon", "upcoming"] {
        assert!(
            registered_with_review_state(&app, &owner, state)
                .await
                .is_empty(),
            "{state}"
        );
    }

    // A review that leaves the date out afterwards keeps it cleared.
    let silent = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "bare-2", 1, "confirmed_unchanged"),
    )
    .await;
    assert_eq!(silent["schedule"]["dueOn"], Value::Null);
    assert_eq!(listed_control().await["reviewDueOn"], Value::Null);

    // A revision made later keeps the date it recorded; only the current one reads the schedule.
    let mut edit = definition("owner", "Change review", &past);
    edit["scope"] = json!("Updated review scope");
    edit["workspaceId"] = json!(workspace);
    edit["memberId"] = json!("owner");
    edit["requestId"] = json!("edit-after");
    edit["expectedRevision"] = json!(1);
    let revisions = format!("{CONTROLS}/{control}/revisions");
    assert_eq!(
        call(&app, &revisions, Some(&owner), Some(edit)).await.0,
        StatusCode::CREATED
    );
    let (_, history) = call(&app, &revisions, Some(&owner), None).await;
    assert_eq!(history["revisions"][0]["reviewDueOn"], Value::Null);
    assert_eq!(history["revisions"][1]["reviewDueOn"], json!(past));

    // With an interval the review sets the next one itself, so a date is refused.
    assert_eq!(
        put(
            &app,
            &format!("{CONTROLS}/{control}/review-interval"),
            &owner,
            interval_body(&workspace, "owner", json!(12))
        )
        .await
        .0,
        StatusCode::OK
    );
    let mut dated = review(&workspace, "owner", "dated", 3, "confirmed_unchanged");
    dated["nextReviewOn"] = json!(later);
    assert_eq!(
        call(&app, &reviews, Some(&owner), Some(dated)).await,
        (StatusCode::CONFLICT, json!({"error":"review_interval_set"}))
    );
    let yearly = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "yearly", 3, "confirmed_unchanged"),
    )
    .await;
    assert_eq!(
        yearly["schedule"]["dueOn"],
        json!(sqlx::query_scalar::<_, String>(
            "SELECT (((statement_timestamp() AT TIME ZONE 'UTC')::date + interval '12 months')::date)::text"
        )
        .fetch_one(&pool)
        .await
        .unwrap())
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_month_on_from_a_longer_month_falls_on_its_last_day() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Payroll", "2031-01-15").await;
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let recorded = record_review(
        &app,
        &owner,
        &control,
        review(&workspace, "owner", "month-end", 1, "confirmed_unchanged"),
    )
    .await;
    let id = recorded["review"]["id"].as_str().unwrap().to_owned();

    for (months, reviewed_at, due_on) in [
        (1, "2026-01-31T23:30:00Z", "2026-02-28"),
        (1, "2028-01-31T00:15:00Z", "2028-02-29"),
        (12, "2028-02-29T12:00:00Z", "2029-02-28"),
        (48, "2028-02-29T12:00:00Z", "2032-02-29"),
    ] {
        backdate(&pool, &workspace, &id, reviewed_at).await;
        assert_eq!(
            put(
                &app,
                &interval,
                &owner,
                interval_body(&workspace, "owner", json!(months))
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, page) = call(&app, &reviews, Some(&owner), None).await;
        assert_eq!(
            page["schedule"]["dueOn"], due_on,
            "{months} months from {reviewed_at}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviews_page_by_cursor_newest_first() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(
        &app,
        &owner,
        &workspace,
        "owner",
        "Encryption",
        "2031-01-15",
    )
    .await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let mut ids = Vec::new();
    for n in 0..31 {
        let recorded = record_review(
            &app,
            &owner,
            &control,
            review(
                &workspace,
                "owner",
                &format!("review-{n}"),
                1,
                "confirmed_unchanged",
            ),
        )
        .await;
        ids.push(recorded["review"]["id"].as_str().unwrap().to_owned());
    }
    ids.reverse();
    let ids_of = |page: &Value| -> Vec<String> {
        page["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .map(|review| review["id"].as_str().unwrap().to_owned())
            .collect()
    };

    let (status, first) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(ids_of(&first), ids[..30].to_vec());
    let cursor = first["nextBefore"].as_str().unwrap().to_owned();
    let (status, second) = call(
        &app,
        &format!("{reviews}?before={cursor}"),
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(ids_of(&second), ids[30..].to_vec());
    assert_eq!(second["nextBefore"], Value::Null);
    assert_eq!(
        call(
            &app,
            &format!("{reviews}?before=newest"),
            Some(&owner),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_writes_need_the_app_origin_and_the_signed_in_member() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control =
        create_control(&app, &owner, &workspace, "owner", "Hardening", "2031-01-15").await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let interval = format!("{CONTROLS}/{control}/review-interval");
    let mismatch = (
        StatusCode::FORBIDDEN,
        json!({"error":"session_binding_mismatch"}),
    );

    for (method, path, body) in [
        (
            "POST",
            reviews.clone(),
            review(&workspace, "owner", "no-origin", 1, "confirmed_unchanged"),
        ),
        (
            "PUT",
            interval.clone(),
            interval_body(&workspace, "owner", json!(12)),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &owner)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    assert_eq!(
        call(
            &app,
            &reviews,
            Some(&owner),
            Some(review(
                &workspace,
                "someone-else",
                "bound",
                1,
                "confirmed_unchanged"
            )),
        )
        .await,
        mismatch
    );
    assert_eq!(
        put(
            &app,
            &interval,
            &owner,
            interval_body(&workspace, "someone-else", json!(12))
        )
        .await,
        mismatch
    );
    let (_, page) = call(&app, &reviews, Some(&owner), None).await;
    assert_eq!(page["reviews"], json!([]));
    assert_eq!(page["schedule"]["intervalMonths"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_request_id_names_either_an_edit_or_a_review_never_both() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let control = create_control(&app, &owner, &workspace, "owner", "Logging", "2031-01-15").await;
    let reviews = format!("{CONTROLS}/{control}/reviews");
    let revisions = format!("{CONTROLS}/{control}/revisions");
    let reused = (StatusCode::CONFLICT, json!({"error":"request_id_reused"}));

    // An edit's request ID cannot also record a review's revision.
    let mut edit = definition("owner", "Logging and alerting", "2031-01-15");
    edit["workspaceId"] = json!(workspace);
    edit["memberId"] = json!("owner");
    edit["requestId"] = json!("q1-2026");
    edit["expectedRevision"] = json!(1);
    assert_eq!(
        call(&app, &revisions, Some(&owner), Some(edit)).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(
            &app,
            &reviews,
            Some(&owner),
            Some(review(&workspace, "owner", "q1-2026", 2, "not_applicable")),
        )
        .await,
        reused
    );

    // A review's revision is no edit to replay.
    let mut changed = review(&workspace, "owner", "q2-2026", 2, "changed");
    changed["definition"] = definition("owner", "Logging, alerting and retention", "2031-01-15");
    let recorded = record_review(&app, &owner, &control, changed).await;
    assert_eq!(recorded["review"]["resultRevision"], 3);
    let mut replay = definition("owner", "Logging, alerting and retention", "2031-01-15");
    replay["workspaceId"] = json!(workspace);
    replay["memberId"] = json!("owner");
    replay["requestId"] = json!("q2-2026");
    replay["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &revisions, Some(&owner), Some(replay)).await,
        reused
    );
    assert_eq!(revision_count(&app, &owner, &control).await, 3);
}
