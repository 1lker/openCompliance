use std::time::Duration;

use super::*;
use crate::remediation_tasks::{
    constants::REMEDIATION_DUE_DAYS_HIGH,
    store::{ONE_TASK_PER_VENDOR_FINDING, SUBJECT_LOCK, SourceKind},
};

const TASKS: &str = "/api/remediations";
/// The days between a finding's review and the day the tests run, so that a due date counted
/// from today cannot pass for one counted from the review.
const REVIEWED_DAYS_AGO: u64 = 10;
/// How long a request is given to reach a lock held by the test before the test goes on.
const QUEUE_WAIT: Duration = Duration::from_millis(500);
/// The Postgres code of a row lock that `NOWAIT` could not take.
const LOCK_NOT_AVAILABLE: &str = "55P03";

impl Fixture {
    fn reviewed_on(&self) -> NaiveDate {
        self.today - Days::new(REVIEWED_DAYS_AGO)
    }

    /// A vendor in a review recorded some days ago with one finding; returns the vendor and the
    /// finding ID.
    async fn vendor_with_finding(&self, name: &str) -> (Value, String) {
        let key = name.to_lowercase().replace(' ', "-");
        let vendor = self.create(&key, name, "none", "processor").await;
        let vendor = self.tier(&vendor, "no", "no").await;
        let (status, body) = self
            .review(
                &vendor,
                &format!("review-{key}"),
                json!({"reviewedOn":self.reviewed_on().to_string(),
                       "findings":[{"title":"No breach notice window","description":"The contract sets none."}]}),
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

    /// Posts in the background, as the operator.
    fn post_later(
        &self,
        path: String,
        body: Value,
    ) -> tokio::task::JoinHandle<(StatusCode, Value)> {
        let (app, cookie) = (self.app.clone(), self.operator.clone());
        tokio::spawn(async move { call(&app, &path, Some(&cookie), Some(body)).await })
    }

    /// Whether another transaction holds the finding's row lock right now.
    async fn finding_locked(&self, finding: &str) -> bool {
        let taken = sqlx::query(
            "SELECT 1 FROM vendor_findings WHERE workspace_id = $1 AND id = $2::bigint FOR UPDATE NOWAIT",
        )
        .bind(&self.workspace)
        .bind(finding)
        .fetch_optional(&self.pool)
        .await;
        taken.is_err_and(|error| {
            error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some(LOCK_NOT_AVAILABLE)
        })
    }

    /// Every task the finding ever opened, newest first.
    async fn finding_tasks(&self, finding: &str) -> Value {
        let (status, page) = call(
            &self.app,
            &format!("{TASKS}?sourceKind=vendor_finding&sourceId={finding}"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page["tasks"].clone()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_opens_a_task_that_closes_only_by_a_decision_with_a_note() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let (vendor, finding) = fx.vendor_with_finding("Payroll provider").await;
    let (status, defaults) = call(
        &fx.app,
        &format!("{TASKS}/due-dates?sourceKind=vendor_finding&sourceId={finding}"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{defaults}");
    // The due date counts from the review, not from the day the item is opened.
    let due = fx.reviewed_on() + Days::new(REMEDIATION_DUE_DAYS_HIGH);
    assert_eq!(defaults["discoveredOn"], fx.reviewed_on().to_string());
    let (status, task) = fx.post(TASKS, fx.opening("open", &finding)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();
    assert_eq!(task["sourceKind"], "vendor_finding");
    assert_eq!(task["status"], "open");
    assert_eq!(task["title"], "No breach notice window");
    assert_eq!(task["owner"]["displayName"], "Priya Shah");
    assert_eq!(task["dueOn"], due.to_string());
    assert_eq!(task["vendor"]["reviewedOn"], fx.reviewed_on().to_string());
    assert_eq!(task["vendor"]["vendorId"], vendor["id"]);
    assert_eq!(task["vendor"]["vendorName"], "Payroll provider");
    assert_eq!(task["vendor"]["findingId"], finding.as_str());
    // The finding names its task; a second opening returns the same task.
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["id"], id.as_str(), "{linked}");
    assert_eq!(linked["status"], "open");
    let (_, again) = fx.post(TASKS, fx.opening("open-again", &finding)).await;
    assert_eq!(again["id"], id.as_str());
    assert_eq!(ids(&fx.finding_tasks(&finding).await), vec![id.clone()]);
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
    // A closed task stays closed: no write reopens it, reassigns it or opens a second one.
    let (status, _) = fx.post(TASKS, fx.opening("reopen", &finding)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let mut reassign = fx.opening("reassign-closed", &finding);
    reassign["ownerMemberId"] = json!("omar");
    let (status, _) = fx.post(TASKS, reassign).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = fx
        .post(
            &format!("{TASKS}/{id}/fix"),
            json!({"workspaceId":fx.workspace,"memberId":"priya","documentId":"1","documentVersion":1}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(ids(&fx.finding_tasks(&finding).await), vec![id.clone()]);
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
    let (status, engagement) = fx
        .engagement(
            json!({
                "workspaceId":fx.workspace,"memberId":"priya","requestId":"audit","title":"Audit",
                "reviewerMemberId":"auditor","periodFrom":"2026-01-01","periodUntil":"2027-01-01",
                "selections":[],"vendorIds":[vendor["id"]]
            }),
            true,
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
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_close_waits_for_a_reassignment_of_the_same_item_and_the_finding_keeps_one_item() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let (vendor, finding) = fx.vendor_with_finding("Race vendor").await;
    let (status, task) = fx.post(TASKS, fx.opening("open", &finding)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();
    // Pause a reassignment after it has locked the finding, by holding the lock it takes next.
    let mut hold = fx.pool.begin().await.unwrap();
    sqlx::query(SUBJECT_LOCK)
        .bind(&fx.workspace)
        .bind(SourceKind::VendorFinding)
        .bind(&finding)
        .execute(&mut *hold)
        .await
        .unwrap();
    let mut reassignment = fx.opening("reassign", &finding);
    reassignment["ownerMemberId"] = json!("omar");
    let reassign = fx.post_later(TASKS.to_owned(), reassignment);
    let mut paused = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        paused = fx.finding_locked(&finding).await;
        if paused {
            break;
        }
    }
    assert!(paused, "the reassignment never reached the finding");
    // A close started now must queue behind the reassignment: finishing first would let the
    // reassignment open a second item for a finding whose item is already closed.
    let close = fx.post_later(
        format!("{TASKS}/{id}/close"),
        fx.closing("Closed while the owner changed."),
    );
    tokio::time::sleep(QUEUE_WAIT).await;
    assert!(
        !close.is_finished(),
        "a close finished while a reassignment of the same finding was in flight"
    );
    hold.commit().await.unwrap();
    let (status, reassigned) = reassign.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["id"], id.as_str());
    assert_eq!(reassigned["owner"]["id"], "omar");
    let (status, closed) = close.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["owner"]["id"], "omar");
    // One item, closed, and the finding still names it.
    let tasks = fx.finding_tasks(&finding).await;
    assert_eq!(ids(&tasks), vec![id.clone()]);
    assert_eq!(tasks[0]["status"], "verified");
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["id"], id.as_str(), "{linked}");
    assert_eq!(linked["status"], "verified");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reassignment_that_waited_for_a_close_is_refused_and_opens_no_second_item() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let (_vendor, finding) = fx.vendor_with_finding("Waiting vendor").await;
    let (status, task) = fx.post(TASKS, fx.opening("open", &finding)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();
    // Pause a close after it has locked the finding, by holding the item row it locks next.
    let mut hold = fx.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM remediation_tasks WHERE workspace_id = $1 AND id = $2::bigint FOR UPDATE",
    )
    .bind(&fx.workspace)
    .bind(&id)
    .execute(&mut *hold)
    .await
    .unwrap();
    let close = fx.post_later(
        format!("{TASKS}/{id}/close"),
        fx.closing("Closed before the owner changed."),
    );
    let mut paused = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        paused = fx.finding_locked(&finding).await;
        if paused {
            break;
        }
    }
    assert!(paused, "the close never locked the finding");
    let mut reassignment = fx.opening("reassign", &finding);
    reassignment["ownerMemberId"] = json!("omar");
    let reassign = fx.post_later(TASKS.to_owned(), reassignment);
    tokio::time::sleep(QUEUE_WAIT).await;
    assert!(
        !reassign.is_finished(),
        "a reassignment finished while a close of the same finding was in flight"
    );
    hold.commit().await.unwrap();
    let (status, closed) = close.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{closed}");
    let (status, refused) = reassign.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(ids(&fx.finding_tasks(&finding).await), vec![id.clone()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_database_refuses_a_second_item_for_the_same_vendor_finding() {
    let fx = fixture(None).await;
    let (_vendor, finding) = fx.vendor_with_finding("Index vendor").await;
    let (status, task) = fx.post(TASKS, fx.opening("open", &finding)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap();
    fx.post(
        &format!("{TASKS}/{id}/close"),
        fx.closing("Closed, so a second item would be an orphan."),
    )
    .await;
    // Even a write that bypasses the routes cannot give the finding another item.
    let copied = sqlx::query(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by, severity,
              default_due_on, due_on)
         SELECT workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by, severity,
                default_due_on, due_on
         FROM remediation_tasks WHERE workspace_id = $1 AND id = $2::bigint",
    )
    .bind(&fx.workspace)
    .bind(id)
    .execute(&fx.pool)
    .await;
    let violated = copied
        .err()
        .and_then(|error| {
            error
                .as_database_error()
                .map(|error| error.constraint().map(str::to_owned))
        })
        .flatten();
    assert_eq!(violated.as_deref(), Some(ONE_TASK_PER_VENDOR_FINDING));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_open_item_whose_owner_left_shows_as_unowned_and_takes_a_new_owner() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let (vendor, finding) = fx.vendor_with_finding("Orphaned vendor").await;
    let mut opening = fx.opening("open", &finding);
    opening["ownerMemberId"] = json!("omar");
    let (status, task) = fx.post(TASKS, opening).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["unowned"], false, "{linked}");
    assert_eq!(linked["severity"], "high");
    let mut tx = fx.pool.begin().await.unwrap();
    crate::members::store::deactivate(&mut tx, &fx.workspace, "omar", "priya")
        .await
        .ok()
        .unwrap();
    tx.commit().await.unwrap();
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["unowned"], true, "{linked}");
    assert_eq!(linked["status"], "open");
    // Needs attention lists the item and names the vendor it belongs to.
    let (_, attention) = call(&fx.app, ATTENTION, Some(&fx.operator), None).await;
    let row = attention["groups"]["missingOwners"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["recordKind"] == "remediation" && row["id"] == id.as_str())
        .unwrap_or_else(|| panic!("{attention}"));
    assert_eq!(row["vendorId"], vendor["id"]);
    // The same route gives the open item a new owner; severity and due date stay as recorded.
    let (status, again) = fx.post(TASKS, fx.opening("new-owner", &finding)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["id"], id.as_str());
    assert_eq!(again["owner"]["id"], "priya");
    assert_eq!(again["dueOn"], task["dueOn"]);
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["unowned"], false, "{linked}");
}
