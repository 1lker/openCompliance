use super::*;

const CONTRIBUTOR: &str =
    "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
     WHERE workspace_id = $1 AND member_id = $2";

fn task(workspace: &str, member: &str, request: &str, owner: &str, repeat: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"requestId":request,
           "title":"Rotate the deploy key","details":"Rotate it and record where.",
           "ownerMemberId":owner,"dueOn":due_in(7),"repeat":repeat})
}

impl Fixture {
    async fn put(&self, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::put(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, cookie)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn edits_name_the_version_they_read_and_contributors_reach_only_their_own_tasks() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let other = f.login(&w, "other", Role::Operator, None).await;
    sqlx::query(CONTRIBUTOR)
        .bind(&w)
        .bind("other")
        .execute(&f.pool)
        .await
        .unwrap();

    let (status, created) = f
        .call(
            "/api/work-items/ad-hoc",
            &operator,
            Some(task(&w, "operator", "task-2", "owner", "none")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let path = format!("/api/work-items/ad-hoc/{id}");

    let edit = |version: i64| {
        json!({"workspaceId":w,"memberId":"operator","expectedVersion":version,
               "title":"Rotate the deploy keys","ownerMemberId":"owner","dueOn":due_in(10),"repeat":"weekly"})
    };
    let (status, edited) = f.put(&path, &operator, edit(1)).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["version"], 2);
    assert_eq!(edited["details"], Value::Null);
    let (status, stale) = f.put(&path, &operator, edit(1)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // A monthly task due on the 31st returns to the 31st after a shorter month.
    let (status, monthly) = f
        .call(
            "/api/work-items/ad-hoc",
            &operator,
            Some(task(&w, "operator", "task-31", "operator", "monthly")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{monthly}");
    let mut occurrence: i64 = monthly["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE ad_hoc_tasks SET due_on = '2099-01-31' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(occurrence)
    .execute(&f.pool)
    .await
    .unwrap();
    for expected in ["2099-02-28", "2099-03-31", "2099-04-30", "2099-05-31"] {
        let (status, done) = f
            .call(
                &format!("/api/work-items/ad-hoc/{occurrence}/complete"),
                &operator,
                Some(json!({"workspaceId":w,"memberId":"operator"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{done}");
        let next: (i64, String) = sqlx::query_as(
            "SELECT id, due_on::text FROM ad_hoc_tasks
             WHERE workspace_id = $1 AND previous_task_id = $2",
        )
        .bind(&w)
        .bind(occurrence)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(next.1, expected);
        occurrence = next.0;
    }

    // The member who asked for a task is told when its owner finishes it, also a later one of its
    // series, and nobody is told of a task they finished themselves.
    let owner = f.login(&w, "owner", Role::Operator, None).await;
    let mut finished = id.clone();
    for _ in 0..2 {
        let (status, done) = f
            .call(
                &format!("/api/work-items/ad-hoc/{finished}/complete"),
                &owner,
                Some(json!({"workspaceId":w,"memberId":"owner"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{done}");
        finished = sqlx::query_scalar(
            "SELECT id::text FROM ad_hoc_tasks WHERE workspace_id = $1 AND previous_task_id::text = $2",
        )
        .bind(&w)
        .bind(&finished)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    }
    let told: Vec<Value> = sqlx::query_scalar(
        "SELECT recipient_scope->'ids' FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'requested_task_finished'",
    )
    .bind(&w)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(told, [json!(["operator"]), json!(["operator"])]);

    // A contributor reads another member's task like a missing one, and cannot write tasks.
    let (status, missing) = f
        .call("/api/work-items/ad-hoc/999999999", &other, None)
        .await;
    let (status_other, hidden) = f.call(&path, &other, None).await;
    assert_eq!(
        (status, status_other),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
    );
    assert_eq!(missing, hidden);
    let (status, refused) = f
        .call(
            "/api/work-items/ad-hoc",
            &other,
            Some(task(&w, "other", "task-3", "other", "none")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");

    // An owner who may not hold assigned work is refused, and a past due date on a new task.
    let mut unknown = task(&w, "operator", "task-4", "nobody", "none");
    let (status, _) = f
        .call("/api/work-items/ad-hoc", &operator, Some(unknown.clone()))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    unknown["ownerMemberId"] = json!("owner");
    unknown["dueOn"] = json!(due_in(-3));
    let (status, past) = f
        .call("/api/work-items/ad-hoc", &operator, Some(unknown))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{past}");

    // Another workspace's task answers exactly like a missing one.
    let elsewhere = access::random_token().unwrap();
    let foreign = f.login(&elsewhere, "operator", Role::Operator, None).await;
    let (status, foreign_body) = f.call(&path, &foreign, None).await;
    let (status_missing, missing_body) = f
        .call("/api/work-items/ad-hoc/999999999", &foreign, None)
        .await;
    assert_eq!(
        (status, status_missing),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
    );
    assert_eq!(foreign_body, missing_body);
    let dismiss =
        json!({"workspaceId": elsewhere, "memberId": "operator", "justification": "Not ours."});
    let (status, foreign_body) = f
        .call(
            &format!("{path}/not-relevant"),
            &foreign,
            Some(dismiss.clone()),
        )
        .await;
    let (status_missing, missing_body) = f
        .call(
            "/api/work-items/ad-hoc/999999999/not-relevant",
            &foreign,
            Some(dismiss),
        )
        .await;
    assert_eq!(
        (status, status_missing),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
    );
    assert_eq!(foreign_body, missing_body);
    // A tracker cannot reassign a task as a contributor, and a corrective action it completes waits for review.
    crate::task_sync::tests::tracker_cannot_reassign_as_contributor_or_close_without_review().await;
}
