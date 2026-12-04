use super::*;

const TASKS: &str = "/api/remediations";

impl Fixture {
    /// A vendor in a recorded review with one finding; returns the vendor and the finding ID.
    async fn vendor_with_finding(&self, name: &str) -> (Value, String) {
        let key = name.to_lowercase().replace(' ', "-");
        let vendor = self.create(&key, name, "none", "processor").await;
        let vendor = self.tier(&vendor, "no", "no").await;
        let (status, body) = self
            .review(
                &vendor,
                &format!("review-{key}"),
                json!({"findings":[{"title":"No breach notice window","description":"The contract sets none."}]}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let finding = body["review"]["findings"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        (body["vendor"].clone(), finding)
    }

    fn opening(&self, request: &str, finding: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":"priya","requestId":request,
               "sourceKind":"vendor_finding","sourceId":finding,"ownerMemberId":"priya","severity":"high"})
    }

    fn closing(&self, note: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":"priya","note":note})
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        call(&self.app, path, Some(&self.operator), Some(body)).await
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_opens_a_task_that_closes_only_by_a_decision_with_a_note() {
    let fx = fixture(None).await;
    let (vendor, finding) = fx.vendor_with_finding("Payroll provider").await;
    let (status, defaults) = call(
        &fx.app,
        &format!("{TASKS}/due-dates?sourceKind=vendor_finding&sourceId={finding}"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{defaults}");
    assert_eq!(defaults["discoveredOn"], fx.today.to_string());
    let (status, task) = fx.post(TASKS, fx.opening("open", &finding)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();
    assert_eq!(task["sourceKind"], "vendor_finding");
    assert_eq!(task["status"], "open");
    assert_eq!(task["title"], "No breach notice window");
    assert_eq!(task["owner"]["displayName"], "Priya Shah");
    assert_eq!(task["dueOn"], (fx.today + Days::new(30)).to_string());
    assert_eq!(task["vendor"]["vendorId"], vendor["id"]);
    assert_eq!(task["vendor"]["vendorName"], "Payroll provider");
    assert_eq!(task["vendor"]["findingId"], finding.as_str());
    // The finding names its task; a second opening returns the same task.
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["id"], id.as_str(), "{linked}");
    assert_eq!(linked["status"], "open");
    let (_, again) = fx.post(TASKS, fx.opening("open-again", &finding)).await;
    assert_eq!(again["id"], id.as_str());
    let (status, page) = call(
        &fx.app,
        &format!("{TASKS}?sourceKind=vendor_finding&sourceId={finding}"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&page["tasks"]), vec![id.clone()]);
    // The owner's My work lists it under its vendor.
    let (_, work) = call(&fx.app, "/api/my-work", Some(&fx.operator), None).await;
    let item = work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap())
        .find(|item| item["kind"] == "remediation_task" && item["id"] == id.as_str())
        .cloned()
        .unwrap_or_else(|| panic!("{work}"));
    assert_eq!(item["parentId"], vendor["id"]);
    // No run or fix document closes it; only a decision with a note does.
    let (status, _) = fx
        .post(
            &format!("{TASKS}/{id}/fix"),
            json!({"workspaceId":fx.workspace,"memberId":"priya","documentId":"1","documentVersion":1}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let close = format!("{TASKS}/{id}/close");
    let (status, _) = fx.post(&close, fx.closing("  ")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, closed) = fx
        .post(
            &close,
            fx.closing("The vendor signed a 72-hour notice addendum."),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "verified");
    assert_eq!(closed["closedBy"], "decision");
    assert_eq!(closed["verifiedBy"]["id"], "priya");
    let last = closed["history"].as_array().unwrap().last().unwrap();
    assert_eq!(last["kind"], "verified");
    assert!(last["note"].is_string(), "{last}");
    let (status, replay) = fx
        .post(
            &close,
            fx.closing("The vendor signed a 72-hour notice addendum."),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["verifiedAt"], closed["verifiedAt"]);
    let (status, _) = fx.post(&close, fx.closing("Another reason.")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // A closed task stays closed: the finding opens no second task.
    let (status, _) = fx.post(TASKS, fx.opening("reopen", &finding)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["status"], "verified");
    assert_eq!(linked["id"], id.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_decision_never_closes_a_task_of_another_source() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "tester", Role::Tester).await;
    let finding: String = sqlx::query_scalar(
        "INSERT INTO external_findings (workspace_id, created_by_member_id, request_id, title, scope,
                                        tester_member_id, remediation_owner_member_id)
         VALUES ($1, 'priya', 'f1', 'Public storage bucket', 'Production', 'tester', 'priya')
         RETURNING id",
    )
    .bind(&fx.workspace)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    let mut body = fx.opening("external", &finding);
    body["sourceKind"] = json!("external_finding");
    let (status, task) = fx.post(TASKS, body).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap();
    let (status, _) = fx
        .post(&format!("{TASKS}/{id}/close"), fx.closing("Looks fine."))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, page) = call(&fx.app, TASKS, Some(&fx.operator), None).await;
    assert_eq!(page["tasks"][0]["status"], "open");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_tasks_refuse_other_roles_and_workspaces() {
    let fx = fixture(None).await;
    let (vendor, finding) = fx.vendor_with_finding("Mail relay").await;
    let (_, task) = fx.post(TASKS, fx.opening("open", &finding)).await;
    let id = task["id"].as_str().unwrap().to_owned();
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let outsider = sign_in(&fx.pool, &fx.app, &fx.workspace, "outsider", Role::Reviewer).await;
    let tester = sign_in(&fx.pool, &fx.app, &fx.workspace, "tester", Role::Tester).await;
    let participant = sign_in(&fx.pool, &fx.app, &fx.workspace, "staff", Role::Participant).await;
    let (status, engagement) = call(
        &fx.app,
        "/api/audit-engagements",
        Some(&fx.operator),
        Some(json!({
            "workspaceId":fx.workspace,"memberId":"priya","requestId":"audit","title":"Audit",
            "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2027-01-01",
            "selections":[],"vendorIds":[vendor["id"]]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    // The reviewer of the vendor's engagement sees the link; a reviewer without the vendor does not.
    let path = format!("{VENDORS}/{}", vendor["id"].as_str().unwrap());
    let (status, body) = call(&fx.app, &path, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["reviews"][0]["findings"][0]["remediation"]["id"],
        id.as_str()
    );
    let (status, body) = call(&fx.app, &path, Some(&outsider), None).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    // Reviewers and testers are refused the task routes; they do not exist for a participant.
    for (cookie, member, refused) in [
        (&reviewer, "auditor", StatusCode::FORBIDDEN),
        (&tester, "tester", StatusCode::FORBIDDEN),
        (&participant, "staff", StatusCode::NOT_FOUND),
    ] {
        let mut body = fx.closing("Not mine to close.");
        body["memberId"] = json!(member);
        let (status, _) = call(
            &fx.app,
            &format!("{TASKS}/{id}/close"),
            Some(cookie),
            Some(body),
        )
        .await;
        assert_eq!(status, refused, "{member}");
        let mut body = fx.opening("other", &finding);
        body["memberId"] = json!(member);
        assert_eq!(
            call(&fx.app, TASKS, Some(cookie), Some(body)).await.0,
            refused,
            "{member}"
        );
        assert_eq!(
            call(&fx.app, TASKS, Some(cookie), None).await.0,
            refused,
            "{member}"
        );
    }
    // Another workspace can neither close the task nor open one from the finding.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let body =
        json!({"workspaceId":foreign_workspace,"memberId":"priya","note":"Closed elsewhere."});
    let (status, _) = call(
        &fx.app,
        &format!("{TASKS}/{id}/close"),
        Some(&foreign),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut body = fx.opening("foreign", &finding);
    body["workspaceId"] = json!(foreign_workspace);
    let (status, _) = call(&fx.app, TASKS, Some(&foreign), Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, page) = call(&fx.app, TASKS, Some(&fx.operator), None).await;
    assert_eq!(page["tasks"][0]["status"], "open");
}
