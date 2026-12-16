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

    /// The free-form task IDs in `cookie`'s own My work, across every group.
    async fn queued_tasks(&self, cookie: &str) -> Vec<String> {
        let (status, work) = self.call("/api/my-work", cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{work}");
        work["groups"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|group| group["items"].as_array().unwrap().iter())
            .filter(|item| item["kind"] == "ad_hoc_task")
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_repeating_task_lands_in_its_owners_work_and_comes_back_once_completed() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let owner = f.login(&w, "owner", Role::Operator, None).await;
    sqlx::query(CONTRIBUTOR)
        .bind(&w)
        .bind("owner")
        .execute(&f.pool)
        .await
        .unwrap();

    let body = task(&w, "operator", "task-1", "owner", "monthly");
    let (status, created) = f
        .call("/api/work-items/ad-hoc", &operator, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["outcome"], Value::Null);
    assert_eq!(created["repeat"], "monthly");

    // The same request replays the task it created; the same request ID with other fields is refused.
    let (status, replayed) = f
        .call("/api/work-items/ad-hoc", &operator, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["id"], id.as_str());
    let mut reused = body;
    reused["title"] = json!("Something else");
    let (status, refused) = f
        .call("/api/work-items/ad-hoc", &operator, Some(reused))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");

    assert_eq!(f.queued_tasks(&owner).await, vec![id.clone()]);

    // Only the owner completes a task.
    let complete = format!("/api/work-items/ad-hoc/{id}/complete");
    let (status, refused) = f
        .call(
            &complete,
            &operator,
            Some(json!({"workspaceId":w,"memberId":"operator"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "remediation_not_assignee");

    let done = json!({"workspaceId":w,"memberId":"owner","note":"Rotated; recorded in the vault."});
    let (status, completed) = f.call(&complete, &owner, Some(done.clone())).await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    assert_eq!(completed["outcome"], "done");
    assert_eq!(completed["closureNote"], "Rotated; recorded in the vault.");
    let next = completed["nextTaskId"].as_str().unwrap().to_owned();

    // A replay of the completion opens no second occurrence.
    let (status, again) = f.call(&complete, &owner, Some(done)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["nextTaskId"], next.as_str());

    let (status, following) = f
        .call(&format!("/api/work-items/ad-hoc/{next}"), &owner, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{following}");
    assert_eq!(following["previousTaskId"], id.as_str());
    assert_eq!(following["outcome"], Value::Null);
    assert!(following["dueOn"].as_str().unwrap() > created["dueOn"].as_str().unwrap());
    assert_eq!(f.queued_tasks(&owner).await, vec![next]);
    // A signed Slack command completes the weekly task once for its owner; a replay or another member changes nothing.
    crate::task_sync::tests::signed_slack_actions_are_scoped_and_replay_safe().await;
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn not_relevant_needs_a_justification_and_another_manager_when_the_task_is_their_own() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let manager = f.login(&w, "manager", Role::Operator, None).await;

    let (status, created) = f
        .call(
            "/api/work-items/ad-hoc",
            &operator,
            Some(task(&w, "operator", "task-5", "operator", "monthly")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let path = format!("/api/work-items/ad-hoc/{id}/not-relevant");

    let (status, _) = f
        .call(
            &path,
            &manager,
            Some(json!({"workspaceId":w,"memberId":"manager","justification":"  "})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let own =
        json!({"workspaceId":w,"memberId":"operator","justification":"No deploy keys any more."});
    let (status, refused) = f.call(&path, &operator, Some(own)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "remediation_self_verification");

    let decided =
        json!({"workspaceId":w,"memberId":"manager","justification":"No deploy keys any more."});
    let (status, closed) = f.call(&path, &manager, Some(decided)).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["outcome"], "not_relevant");
    assert_eq!(closed["closureNote"], "No deploy keys any more.");
    assert_eq!(closed["nextTaskId"], Value::Null);
    assert!(f.queued_tasks(&operator).await.is_empty());

    let (status, _) = f
        .call(
            &format!("/api/work-items/ad-hoc/{id}/complete"),
            &operator,
            Some(json!({"workspaceId":w,"memberId":"operator"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'work_marked_not_relevant'",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_tasks_that_close_by_decision_and_are_not_checks_may_be_not_relevant() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;

    let (status, vendor) = f
        .call(
            "/api/vendors",
            &operator,
            Some(json!({
                "workspaceId": w, "memberId": "operator", "requestId": "vendor-nr-1",
                "name": "Analytics", "service": "Synthetic hosted service",
                "ownerMemberId": "owner", "dataShared": "none", "processingRole": "processor",
                "country": "Ireland",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{vendor}");
    let vendor_id = vendor["vendor"]["id"].as_str().unwrap().to_owned();
    let (status, tiered) = f
        .call(
            &format!("/api/vendors/{vendor_id}/tier"),
            &operator,
            Some(json!({
                "workspaceId": w, "memberId": "operator", "requestId": "tier-nr-1",
                "expectedRevision": vendor["vendor"]["revision"],
                "answers": {"system_access": "no", "service_dependency": "no"},
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{tiered}");
    let (status, reviewed) = f
        .call(
            &format!("/api/vendors/{vendor_id}/reviews"),
            &operator,
            Some(json!({
                "workspaceId": w, "memberId": "operator", "requestId": "review-nr-1",
                "expectedRevision": tiered["vendor"]["revision"],
                "reviewedOn": Utc::now().date_naive().to_string(), "decision": "continue",
                "findings": [{"title": "No breach notice window", "description": "The contract sets none."}],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let finding = reviewed["review"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, finding_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(json!({
                "workspaceId": w, "memberId": "operator", "requestId": "nr-finding",
                "sourceKind": "vendor_finding", "sourceId": finding,
                "ownerMemberId": "owner", "severity": "high",
            })),
        )
        .await;
    assert!(status.is_success(), "{finding_task}");
    let finding_task = finding_task["id"].as_str().unwrap().to_owned();

    let failed = f
        .google_run(
            "C03notrelevant",
            Utc::now() - Duration::hours(2),
            &[false],
            None,
        )
        .await;
    let (status, check_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "nr-check", &failed, "owner", &due_in(14))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{check_task}");
    let check_task = check_task["id"].as_str().unwrap().to_owned();

    let not_relevant = json!({"workspaceId":w,"memberId":"operator","note":"The accounts were already removed.","notRelevant":true});
    let (status, refused) = f
        .call(
            &format!("/api/remediations/{check_task}/close"),
            &operator,
            Some(not_relevant.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "remediation_not_eligible");

    // A needs-work control review clears by the work or a new review, never as not relevant.
    let (status, control) = f
        .call(
            "/api/controls",
            &operator,
            Some(json!({
                "workspaceId": w, "memberId": "operator", "requestId": "ctrl-nr-1",
                "title": "Quarterly access review",
                "objective": "Review all privileged access every quarter.",
                "scope": "Production systems", "ownerMemberId": "owner",
                "applicability": "applicable", "nextReviewOn": "2027-03-01",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let (status, review) = f
        .call(
            &format!("/api/controls/{control_id}/reviews"),
            &operator,
            Some(json!({
                "workspaceId": w, "memberId": "operator", "requestId": "rev-nr-1",
                "expectedRevision": 1, "outcome": "needs_work",
                "note": "Two dormant admin accounts still active.",
                "remediation": {"ownerMemberId": "owner", "severity": "high"}
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{review}");
    let review_task: String = sqlx::query_scalar(
        "SELECT id::text FROM remediation_tasks
         WHERE workspace_id = $1 AND source_kind::text = 'control_review'",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let (status, refused) = f
        .call(
            &format!("/api/remediations/{review_task}/close"),
            &operator,
            Some(not_relevant.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "remediation_not_eligible");

    let (status, closed) = f
        .call(
            &format!("/api/remediations/{finding_task}/close"),
            &operator,
            Some(not_relevant.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["closedBy"], "not_relevant");
    assert_eq!(closed["closureNote"], "The accounts were already removed.");

    // The same note without the flag is a different closure, not a replay.
    let mut plain = not_relevant;
    plain["notRelevant"] = json!(false);
    let (status, _) = f
        .call(
            &format!("/api/remediations/{finding_task}/close"),
            &operator,
            Some(plain),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}
