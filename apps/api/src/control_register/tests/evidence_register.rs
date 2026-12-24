use chrono::Days;

use super::*;

const REGISTER: &str = "/api/workspace/evidence-requests";
const REASSIGN: &str = "/api/workspace/evidence-requests/reassign";
const DUE_DATE: &str = "/api/workspace/evidence-requests/due-date";
const MY_WORK: &str = "/api/my-work";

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

/// The evidence requests in a member's My work, every group, as `(control, request)` keys.
fn my_work_requests(body: &Value) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for group in body["groups"].as_object().unwrap().values() {
        for item in group["items"].as_array().unwrap() {
            if item["kind"] == "evidence_request" {
                found.push((
                    item["parentId"].as_str().unwrap().to_owned(),
                    item["id"].as_str().unwrap().to_owned(),
                ));
            }
        }
    }
    found.sort();
    found
}

struct Fixture {
    app: Router,
    workspace: String,
    operator: String,
    today: NaiveDate,
}

impl Fixture {
    async fn control(&self, request_id: &str, title: &str) -> String {
        let (status, body) = call(
            &self.app,
            CONTROLS,
            Some(&self.operator),
            Some(json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "title":title,"objective":"Keep the evidence current.","scope":"Production",
                "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2030-01-02"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["control"]["id"].as_str().unwrap().to_owned()
    }

    async fn request(
        &self,
        control: &str,
        request_id: &str,
        assignee: &str,
        due_on: NaiveDate,
    ) -> (String, String) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/evidence-requests"),
            Some(&self.operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "expectedRevision":1,"assigneeMemberId":assignee,
                "prompt":"Provide the access review export.","dueOn":due_on}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        (
            control.to_owned(),
            body["request"]["id"].as_str().unwrap().to_owned(),
        )
    }

    async fn register(&self, query: &str) -> Value {
        let (status, body) = call(
            &self.app,
            &format!("{REGISTER}{query}"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        body
    }
}

fn key_json(key: &(String, String)) -> Value {
    json!({"controlId":key.0,"id":key.1})
}

impl Fixture {
    /// The fixture operator, as assignee, submits a custody record for request `key`.
    async fn submit(&self, key: &(String, String), request_id: &str) {
        let (status, body) = call(
            &self.app,
            &format!("{CONTROLS}/{}/evidence-requests/{}/submit", key.0, key.1),
            Some(&self.operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "submission":{"kind":"record","title":"Access review export",
                    "documentReference":format!("private-{request_id}"),
                    "documentDigest":format!("sha256:{}","d".repeat(64)),"evidenceOn":self.today}}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reassigning_three_requests_at_once_moves_them_to_the_new_owners_my_work() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let first = fixture.control("first-control", "Access reviews").await;
    let second = fixture.control("second-control", "Backups").await;
    let a = fixture.request(&first, "a", "operator", due).await;
    let b = fixture.request(&first, "b", "operator", due).await;
    let c = fixture.request(&second, "c", "participant", due).await;
    let untouched = fixture.request(&second, "untouched", "operator", due).await;
    let (_, before) = call(&app, MY_WORK, Some(&priya), None).await;
    assert!(my_work_requests(&before).is_empty());

    let batch = json!({"workspaceId":workspace,"memberId":"operator","requestId":"bulk-reassign",
        "requests":[key_json(&a),key_json(&b),key_json(&c)],
        "assigneeMemberId":"priya","reason":"Priya runs the access review this quarter."});
    let (status, moved) = call(&app, REASSIGN, Some(&operator), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["updated"].as_array().unwrap().len(), 3);
    assert_eq!(moved["skipped"], json!([]));
    let (_, after) = call(&app, MY_WORK, Some(&priya), None).await;
    let mut expected = vec![a.clone(), b.clone(), c.clone()];
    expected.sort();
    assert_eq!(my_work_requests(&after), expected);
    let (_, left_behind) = call(&app, MY_WORK, Some(&participant), None).await;
    assert!(my_work_requests(&left_behind).is_empty());
    let (_, still_mine) = call(&app, MY_WORK, Some(&operator), None).await;
    assert_eq!(
        my_work_requests(&still_mine),
        std::slice::from_ref(&untouched)
    );
    // The reason and the earlier assignee stay on each request.
    let (_, detail) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}", c.0, c.1),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        detail["request"]["reassignments"][0]["from"]["id"],
        "participant"
    );
    assert_eq!(detail["request"]["reassignments"][0]["to"]["id"], "priya");

    // An exact retry answers the same; the request ID with other content is refused.
    let (status, again) = call(&app, REASSIGN, Some(&operator), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["updated"], moved["updated"]);
    let mut reused = batch.clone();
    reused["reason"] = json!("Another reason.");
    let (status, _) = call(&app, REASSIGN, Some(&operator), Some(reused)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A request already with the assignee, or answered, is skipped and named.
    let (status, submitted) = call(
        &app,
        &format!("{CONTROLS}/{}/evidence-requests/{}/submit", untouched.0, untouched.1),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"untouched-submission",
            "submission":{"kind":"record","title":"Backup export",
                "documentReference":"private-backup","documentDigest":format!("sha256:{}","c".repeat(64)),
                "evidenceOn":today}})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    // Sent but not accepted is told apart from never sent, in the row, the counts and the filter.
    let sent = fixture.register("?state=not_accepted").await;
    assert_eq!(sent["requests"][0]["id"], untouched.1.as_str(), "{sent}");
    assert_eq!(
        (&sent["matching"], &sent["counts"]["neverProvided"]),
        (&json!(1), &json!(3)),
        "{sent}"
    );
    let (status, partial) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"second-batch",
            "requests":[key_json(&a),key_json(&untouched)],"assigneeMemberId":"priya","reason":"Again."})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{partial}");
    assert_eq!(partial["updated"], json!([]));
    assert_eq!(
        partial["skipped"],
        json!([{"controlId":a.0,"id":a.1,"reason":"unchanged"},
               {"controlId":untouched.0,"id":untouched.1,"reason":"not_open"}])
    );

    // A new due date for two requests at once, kept with the earlier one.
    let new_due = today.checked_add_days(Days::new(20)).unwrap();
    let (status, dated) = call(
        &app,
        DUE_DATE,
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"bulk-due",
            "requests":[key_json(&a),key_json(&b)],"dueOn":new_due,"reason":"The audit moved."}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dated}");
    assert_eq!(dated["updated"].as_array().unwrap().len(), 2);
    let register = fixture.register(&format!("?control={first}")).await;
    for request in register["requests"].as_array().unwrap() {
        assert_eq!(request["dueOn"], json!(new_due));
    }
    let changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_evidence_request_due_changes WHERE workspace_id=$1 AND from_due_on=$2 AND to_due_on=$3",
    )
    .bind(&workspace)
    .bind(due)
    .bind(new_due)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(changes, 2);

    // Refusals: no requests, a repeated request, an assignee who may not be asked, another role.
    for (input, expected) in [
        (json!({"requests":[]}), StatusCode::BAD_REQUEST),
        (
            json!({"requests":[key_json(&a),key_json(&a)]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"assigneeMemberId":"reviewer"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"requests":[{"controlId":first,"id":"999999"}]}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let mut body = json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("refused-{}", expected.as_u16()),
            "requests":[key_json(&b)],"assigneeMemberId":"participant","reason":"Refused."});
        for (field, value) in input.as_object().unwrap() {
            body[field] = value.clone();
        }
        let (status, answer) = call(&app, REASSIGN, Some(&operator), Some(body)).await;
        assert_eq!(status, expected, "{input}: {answer}");
    }
    let (status, _) = call(&app, REASSIGN, Some(&reviewer), Some(batch)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// Backends that wait, directly or behind another waiter, on a lock `holder` holds.
async fn waiting_on(pool: &PgPool, holder: i32) -> i64 {
    sqlx::query_scalar(
        "WITH RECURSIVE waiting(pid) AS (
             SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
             UNION
             SELECT activity.pid FROM pg_stat_activity activity
             JOIN waiting ON waiting.pid = ANY(pg_blocking_pids(activity.pid))
         )
         SELECT count(*) FROM waiting",
    )
    .bind(holder)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Returns once `count` backends wait on the locks `holder` holds; fails after ten seconds.
async fn until_waiting(pool: &PgPool, holder: i32, count: i64) {
    for _ in 0..400 {
        if waiting_on(pool, holder).await >= count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{count} calls never waited on backend {holder}");
}

/// Sends `body` to `path` as the cookie's member, on its own task.
fn send(
    app: &Router,
    path: &'static str,
    cookie: &str,
    body: Value,
) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let (app, cookie) = (app.clone(), cookie.to_owned());
    tokio::spawn(async move { call(&app, path, Some(&cookie), Some(body)).await })
}

/// A transaction that holds `statement` (a row lock) and the backend it runs on.
async fn hold(
    pool: &PgPool,
    statement: &str,
    workspace: &str,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut held = pool.begin().await.unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(workspace)
        .execute(&mut *held)
        .await
        .unwrap();
    (held, holder)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retry_that_races_the_first_bulk_call_reads_its_answer() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let control = fixture.control("raced-control", "Access reviews").await;
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let a = fixture.request(&control, "a", "operator", due).await;
    let b = fixture.request(&control, "b", "operator", due).await;
    let requests = json!([key_json(&a), key_json(&b)]);
    for (path, body, other) in [
        (
            REASSIGN,
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"raced-reassign",
                "requests":requests,"assigneeMemberId":"priya","reason":"Priya runs it."}),
            ("reason", json!("Another reason.")),
        ),
        (
            DUE_DATE,
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"raced-due",
                "requests":requests,"dueOn":today.checked_add_days(Days::new(20)).unwrap(),
                "reason":"The audit moved."}),
            (
                "dueOn",
                json!(today.checked_add_days(Days::new(30)).unwrap()),
            ),
        ),
    ] {
        // The first call waits on the control; its retry and a reuse of its request ID with other
        // content arrive while it waits.
        let (held, holder) = hold(
            &pool,
            &format!(
                "SELECT 1 FROM program_controls WHERE workspace_id=$1 AND id={control} FOR UPDATE"
            ),
            &workspace,
        )
        .await;
        let first = send(&app, path, &operator, body.clone());
        until_waiting(&pool, holder, 1).await;
        let retry = send(&app, path, &operator, body.clone());
        let mut changed = body.clone();
        changed[other.0] = other.1;
        let reused = send(&app, path, &operator, changed);
        until_waiting(&pool, holder, 3).await;
        held.commit().await.unwrap();
        let (status, answer) = first.await.unwrap();
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
        assert_eq!(answer["updated"].as_array().unwrap().len(), 2, "{answer}");
        assert_eq!(retry.await.unwrap(), (StatusCode::OK, answer), "{path}");
        assert_eq!(
            reused.await.unwrap(),
            (StatusCode::CONFLICT, json!({"error":"request_id_reused"})),
            "{path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_new_due_date_before_today_is_refused_as_at_request_creation() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let control = fixture.control("dated-control", "Access reviews").await;
    let request = fixture
        .request(
            &control,
            "dated",
            "operator",
            today.checked_add_days(Days::new(10)).unwrap(),
        )
        .await;
    let move_to = |nonce: &str, due_on: NaiveDate| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":nonce,
            "requests":[key_json(&request)],"dueOn":due_on,"reason":"The audit moved."})
    };
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    assert_eq!(
        call(
            &app,
            DUE_DATE,
            Some(&operator),
            Some(move_to("past", yesterday))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_due_date"}))
    );
    let unchanged = fixture.register("").await;
    assert_eq!(
        unchanged["requests"][0]["dueOn"],
        json!(today.checked_add_days(Days::new(10)).unwrap())
    );
    let (status, moved) = call(
        &app,
        DUE_DATE,
        Some(&operator),
        Some(move_to("today", today)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["updated"], json!([key_json(&request)]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_due_date_change_answers_retries_reuse_skips_and_refusals() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let (due, new_due) = (
        today.checked_add_days(Days::new(10)).unwrap(),
        today.checked_add_days(Days::new(20)).unwrap(),
    );
    let control = fixture.control("due-control", "Access reviews").await;
    let open = fixture.request(&control, "open", "operator", due).await;
    let answered = fixture.request(&control, "answered", "operator", due).await;
    let already = fixture
        .request(&control, "already", "operator", new_due)
        .await;
    fixture.submit(&answered, "answered-submission").await;
    let batch = |nonce: &str, due_on: NaiveDate, requests: Vec<Value>| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":nonce,
            "requests":requests,"dueOn":due_on,"reason":"The audit moved."})
    };
    let first = batch(
        "due-1",
        new_due,
        vec![key_json(&answered), key_json(&open), key_json(&already)],
    );

    // Only the open request that does not have the date yet moves; the others are named, in
    // the order sent.
    let (status, moved) = call(&app, DUE_DATE, Some(&operator), Some(first.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(moved["updated"], json!([key_json(&open)]));
    assert_eq!(
        moved["skipped"],
        json!([{"controlId":answered.0,"id":answered.1,"reason":"not_open"},
               {"controlId":already.0,"id":already.1,"reason":"unchanged"}])
    );
    let after = fixture.register("").await;
    for request in after["requests"].as_array().unwrap() {
        let expected = if request["id"] == answered.1.as_str() {
            due
        } else {
            new_due
        };
        assert_eq!(request["dueOn"], json!(expected), "{request}");
    }

    // An exact retry answers the same; the request ID with other content, or already used by a
    // bulk reassignment, is refused.
    let (status, again) = call(&app, DUE_DATE, Some(&operator), Some(first.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["updated"], moved["updated"]);
    assert_eq!(again["skipped"], moved["skipped"]);
    let reused = (StatusCode::CONFLICT, json!({"error":"request_id_reused"}));
    let mut other_date = first.clone();
    other_date["dueOn"] = json!(today.checked_add_days(Days::new(30)).unwrap());
    assert_eq!(
        call(&app, DUE_DATE, Some(&operator), Some(other_date)).await,
        reused
    );
    let reassignment = json!({"workspaceId":workspace,"memberId":"operator","requestId":"due-1",
        "requests":[key_json(&open)],"assigneeMemberId":"priya","reason":"Priya runs it."});
    assert_eq!(
        call(&app, REASSIGN, Some(&operator), Some(reassignment.clone())).await,
        reused
    );
    let mut reassigned = reassignment.clone();
    reassigned["requestId"] = json!("move-1");
    let (status, body) = call(&app, REASSIGN, Some(&operator), Some(reassigned)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        call(
            &app,
            DUE_DATE,
            Some(&operator),
            Some(batch(
                "move-1",
                today.checked_add_days(Days::new(30)).unwrap(),
                vec![key_json(&open)]
            ))
        )
        .await,
        reused
    );

    // Refusals: no requests, a repeated request, a blank reason, a request that does not exist,
    // another member's actor binding and another role.
    let later = today.checked_add_days(Days::new(40)).unwrap();
    for (body, expected) in [
        (batch("empty", later, vec![]), StatusCode::BAD_REQUEST),
        (
            batch("repeated", later, vec![key_json(&open), key_json(&open)]),
            StatusCode::BAD_REQUEST,
        ),
        (
            {
                let mut blank = batch("blank", later, vec![key_json(&open)]);
                blank["reason"] = json!("  ");
                blank
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            batch(
                "missing",
                later,
                vec![json!({"controlId":control,"id":i64::MAX.to_string()})],
            ),
            StatusCode::NOT_FOUND,
        ),
        (
            {
                let mut bound = batch("bound", later, vec![key_json(&open)]);
                bound["memberId"] = json!("priya");
                bound
            },
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, answer) = call(&app, DUE_DATE, Some(&operator), Some(body.clone())).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
    let mut as_reviewer = batch("reviewer", later, vec![key_json(&open)]);
    as_reviewer["memberId"] = json!("reviewer");
    assert_eq!(
        call(&app, DUE_DATE, Some(&reviewer), Some(as_reviewer)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let unchanged = fixture.register(&format!("?control={control}")).await;
    let open_row = unchanged["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == open.1.as_str())
        .cloned()
        .unwrap();
    assert_eq!(open_row["dueOn"], json!(new_due));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_bulk_actions_read_another_workspace_as_missing_and_roll_back_the_whole_batch() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;
    let _outsider = sign_in(&pool, &app, &other_workspace, "outsider", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today,
    };
    let elsewhere = Fixture {
        app: app.clone(),
        workspace: other_workspace.clone(),
        operator: foreign,
        today,
    };
    let due = today.checked_add_days(Days::new(10)).unwrap();
    let control = fixture.control("own-control", "Access reviews").await;
    let first = fixture.request(&control, "first", "operator", due).await;
    let foreign_control = elsewhere.control("foreign-control", "Backups").await;
    let foreign_request = elsewhere
        .request(&foreign_control, "foreign", "operator", due)
        .await;
    let absent = i64::MAX.to_string();
    let new_due = today.checked_add_days(Days::new(20)).unwrap();
    let bodies = |nonce: &str, requests: Vec<Value>| {
        [
            (
                REASSIGN,
                json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("{nonce}-reassign"),
                    "requests":requests,"assigneeMemberId":"priya","reason":"Priya runs it."}),
            ),
            (
                DUE_DATE,
                json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("{nonce}-due"),
                    "requests":requests,"dueOn":new_due,"reason":"The audit moved."}),
            ),
        ]
    };
    // Another workspace's control and request, or its request under one of ours, answer exactly
    // as ones that do not exist.
    for (foreign_key, absent_key) in [
        (
            key_json(&foreign_request),
            json!({"controlId":absent,"id":foreign_request.1}),
        ),
        (
            json!({"controlId":control,"id":foreign_request.1}),
            json!({"controlId":control,"id":absent}),
        ),
    ] {
        for ((path, named), (_, missing)) in bodies("foreign", vec![key_json(&first), foreign_key])
            .into_iter()
            .zip(bodies("absent", vec![key_json(&first), absent_key]))
        {
            let refused = call(&app, path, Some(&operator), Some(named)).await;
            assert_eq!(refused.0, StatusCode::NOT_FOUND, "{path}: {}", refused.1);
            assert_eq!(
                refused,
                call(&app, path, Some(&operator), Some(missing)).await,
                "{path}"
            );
        }
    }
    // A member of another workspace answers as a member who does not exist.
    let assignee = |member: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("to-{member}"),
            "requests":[key_json(&first)],"assigneeMemberId":member,"reason":"Moved."})
    };
    let refused = call(&app, REASSIGN, Some(&operator), Some(assignee("outsider"))).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", refused.1);
    assert_eq!(
        refused,
        call(&app, REASSIGN, Some(&operator), Some(assignee("nobody"))).await
    );

    // The first request was changed before the later one was refused; nothing of it stays, and
    // the request ID was not used.
    let unchanged = fixture.register("").await;
    assert_eq!(unchanged["requests"][0]["assignee"]["id"], "operator");
    assert_eq!(unchanged["requests"][0]["dueOn"], json!(due));
    let recorded: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM control_evidence_request_reassignments WHERE workspace_id=$1)
              + (SELECT count(*) FROM control_evidence_request_due_changes WHERE workspace_id=$1)
              + (SELECT count(*) FROM control_evidence_request_batches WHERE workspace_id=$1)
              + (SELECT count(*) FROM access_events WHERE workspace_id=$1
                   AND kind IN ('control_evidence_request_reassigned','control_evidence_request_due_date_changed'))",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0);
    for (path, body) in bodies("absent", vec![key_json(&first)]) {
        let (status, answer) = call(&app, path, Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
        assert_eq!(answer["updated"], json!([key_json(&first)]));
    }
}

/// The `(control, request)` keys of every request a bulk answer took, changed or skipped.
fn taken(answer: &Value) -> Vec<(String, String)> {
    ["updated", "skipped"]
        .iter()
        .flat_map(|field| answer[*field].as_array().unwrap().iter())
        .map(|key| {
            (
                key["controlId"].as_str().unwrap().to_owned(),
                key["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// Runs a bulk action over the filters to its end as the register does, one call at a time, each
/// under its own request ID: every later call sends the previous answer's `remaining` as its count,
/// `nextAfter` as `after` and its `fingerprint`. Each call must take a page of requests, or all that remain, so the
/// count the next call sends is smaller than the last one's and the run ends: after at most
/// `count` calls, and after one call per page when nothing changes under it. Returns every answer.
async fn run_matching(
    app: &Router,
    operator: &str,
    path: &str,
    mut body: Value,
    prefix: &str,
) -> Vec<Value> {
    let confirmed = body["matching"]["count"].as_i64().unwrap();
    let mut answers: Vec<Value> = Vec::new();
    loop {
        assert!(
            (answers.len() as i64) < confirmed,
            "the run took more calls than requests"
        );
        body["requestId"] = json!(format!("{prefix}-{}", answers.len()));
        let (status, answer) = call(app, path, Some(operator), Some(body.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let count = body["matching"]["count"].as_i64().unwrap();
        let took = taken(&answer).len() as i64;
        assert_eq!(took, count.min(PAGE_SIZE as i64), "{answer}");
        let remaining = answer["remaining"].as_i64().unwrap();
        assert_eq!(remaining, count - took, "{answer}");
        if remaining == 0 {
            assert!(answer["nextAfter"].is_null(), "{answer}");
            assert!(answer["fingerprint"].is_null(), "{answer}");
            answers.push(answer);
            return answers;
        }
        assert_eq!(
            answer["fingerprint"].as_str().unwrap().len(),
            64,
            "{answer}"
        );
        let last = taken(&answer)
            .into_iter()
            .max_by_key(|(control, id)| {
                (control.parse::<i64>().unwrap(), id.parse::<i64>().unwrap())
            })
            .unwrap();
        assert_eq!(answer["nextAfter"], key_json(&last), "{answer}");
        body["matching"]["count"] = json!(remaining);
        body["matching"]["after"] = answer["nextAfter"].clone();
        body["matching"]["fingerprint"] = answer["fingerprint"].clone();
        answers.push(answer);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_action_over_the_filters_refuses_when_its_remaining_requests_change_but_not_their_count()
 {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _priya = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let _alex = sign_in(&pool, &app, &workspace, "alex", Role::Operator).await;
    let fixture = Fixture {
        app: app.clone(),
        workspace: workspace.clone(),
        operator: operator.clone(),
        today: NaiveDate::MIN,
    };
    // Each control holds first one request of Alex's, so it comes before every other by request
    // ID, then 36 of the operator's, on two pages of a run under the owner filter.
    let insert = |control: i64, assignee: &'static str, prefix: String, count: i32| {
        let (pool, workspace) = (pool.clone(), workspace.clone());
        async move {
            sqlx::query(
                "INSERT INTO control_evidence_requests (workspace_id,control_id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
                 SELECT $1,$2,1,$3,'Changing request ' || n,DATE '2030-01-01' + (n % 3),'operator',$4 || n
                 FROM generate_series(1,$5) n",
            )
            .bind(&workspace)
            .bind(control)
            .bind(assignee)
            .bind(prefix)
            .bind(count)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let control = |request_id: &'static str| {
        let fixture = &fixture;
        let insert = &insert;
        async move {
            let control: i64 = fixture
                .control(request_id, "Change approvals")
                .await
                .parse()
                .unwrap();
            insert(control, "alex", format!("{request_id}-early-"), 1).await;
            insert(control, "operator", format!("{request_id}-"), 36).await;
            control
        }
    };
    let reassign = |request_id: &str, control: i64| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
            "matching":{"control":control.to_string(),"owner":"operator","count":36},
            "assigneeMemberId":"priya","reason":"Priya runs change approvals this quarter."})
    };
    let next = |mut body: Value, request_id: &str, answer: &Value| {
        body["requestId"] = json!(request_id);
        body["matching"]["count"] = answer["remaining"].clone();
        body["matching"]["after"] = answer["nextAfter"].clone();
        body["matching"]["fingerprint"] = answer["fingerprint"].clone();
        body
    };
    let held_by = |control: i64, member: &'static str| {
        let (pool, workspace) = (pool.clone(), workspace.clone());
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM control_evidence_requests
                 WHERE workspace_id=$1 AND control_id=$2 AND assignee_member_id=$3",
            )
            .bind(&workspace)
            .bind(control)
            .bind(member)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let changed = (
        StatusCode::CONFLICT,
        json!({"error":"evidence_requests_changed"}),
    );

    // One request after the first call's leaves the filter and a new one joins it there: the next
    // call counts the same number, but not the requests the first call left, and changes nothing.
    let swapped = control("swapped-control").await;
    let (status, first) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(reassign("swapped-0", swapped)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["updated"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(first["remaining"], 6);
    let fingerprint = first["fingerprint"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 64);
    // The fingerprint goes with `after`: either one alone, or a malformed one, is refused.
    let mut alone = next(reassign("", swapped), "fingerprint-alone", &first);
    alone["matching"]
        .as_object_mut()
        .unwrap()
        .remove("after")
        .unwrap();
    let mut missing = next(reassign("", swapped), "fingerprint-missing", &first);
    missing["matching"]
        .as_object_mut()
        .unwrap()
        .remove("fingerprint")
        .unwrap();
    let mut malformed = next(reassign("", swapped), "fingerprint-malformed", &first);
    malformed["matching"]["fingerprint"] = json!(fingerprint.to_uppercase());
    for refused in [alone, missing, malformed] {
        let (status, body) = call(&app, REASSIGN, Some(&operator), Some(refused)).await;
        assert_eq!(
            (status, body),
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    let last = first["nextAfter"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id='alex'
         WHERE workspace_id=$1 AND control_id=$2
           AND id=(SELECT max(id) FROM control_evidence_requests WHERE workspace_id=$1 AND control_id=$2)",
    )
    .bind(&workspace)
    .bind(swapped)
    .execute(&pool)
    .await
    .unwrap();
    insert(swapped, "operator", "swapped-late-".to_owned(), 1).await;
    let recounted = fixture
        .register(&format!("?control={swapped}&owner=operator"))
        .await;
    assert_eq!(recounted["awaitingMatching"], 6, "the count stays the same");
    let before = held_by(swapped, "priya").await;
    let (status, body) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(next(reassign("", swapped), "swapped-1", &first)),
    )
    .await;
    assert_eq!((status, body), changed);
    assert_eq!(held_by(swapped, "priya").await, before);
    let late: i64 = sqlx::query_scalar(
        "SELECT id FROM control_evidence_requests WHERE workspace_id=$1 AND request_id='swapped-late-1'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(late > last, "the new request comes after the first call's");

    // A request before the first call's last one that the run passed over joins the filter: the
    // requests after it are the same, but the run would never reach this one, so the next call
    // changes nothing.
    let behind = control("behind-control").await;
    let (status, first) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(reassign("behind-0", behind)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["remaining"], 6);
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id='operator'
         WHERE workspace_id=$1 AND request_id='behind-control-early-1'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let before = held_by(behind, "priya").await;
    let (status, body) = call(
        &app,
        REASSIGN,
        Some(&operator),
        Some(next(reassign("", behind), "behind-1", &first)),
    )
    .await;
    assert_eq!((status, body), changed);
    assert_eq!(held_by(behind, "priya").await, before);
    // Read again, the register counts the seven that match now, and a run over them from the start
    // moves every one, the one passed over included.
    let recounted = fixture
        .register(&format!("?control={behind}&owner=operator"))
        .await;
    assert_eq!(recounted["awaitingMatching"], 7);
    let mut restart = reassign("", behind);
    restart["matching"]["count"] = json!(7);
    let answers = run_matching(&app, &operator, REASSIGN, restart, "behind-again").await;
    assert_eq!(answers.len(), 1);
    assert_eq!(held_by(behind, "operator").await, 0);
    assert_eq!(held_by(behind, "priya").await, 37);

    // A new due date: a request the first call already gave it, then given another date, matches
    // the filters again without the date the run gives, and the next call changes nothing.
    let dated = control("dated-control").await;
    let target = NaiveDate::from_ymd_opt(2031, 1, 1).unwrap();
    let due = json!({"workspaceId":workspace,"memberId":"operator","requestId":"dated-0",
        "matching":{"control":dated.to_string(),"count":37},"dueOn":target,"reason":"The audit moved."});
    let (status, first) = call(&app, DUE_DATE, Some(&operator), Some(due.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["remaining"], 7);
    sqlx::query(
        "UPDATE control_evidence_requests SET due_on=$2 WHERE workspace_id=$1 AND request_id='dated-control-early-1'",
    )
    .bind(&workspace)
    .bind(target.checked_add_days(Days::new(1)).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let moved = |pool: PgPool, workspace: String| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM control_evidence_requests WHERE workspace_id=$1 AND due_on=$2",
        )
        .bind(&workspace)
        .bind(target)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(moved(pool.clone(), workspace.clone()).await, 29);
    let (status, body) = call(
        &app,
        DUE_DATE,
        Some(&operator),
        Some(next(due, "dated-1", &first)),
    )
    .await;
    assert_eq!((status, body), changed);
    assert_eq!(moved(pool.clone(), workspace.clone()).await, 29);
}
