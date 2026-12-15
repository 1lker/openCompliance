use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use axum::body::to_bytes;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;
use crate::{
    capabilities::Preset,
    evidence_store::EvidenceStore,
    remediation_tasks::{
        constants::REMEDIATION_DUE_DAYS_HIGH,
        store::{ONE_TASK_PER_VENDOR_FINDING, SUBJECT_LOCK, SourceKind},
    },
};

const TASKS: &str = "/api/remediations";
/// The days between a finding's review and the day the tests run, so that a due date counted
/// from today cannot pass for one counted from the review.
const REVIEWED_DAYS_AGO: u64 = 10;
/// How long a test waits for a spawned request to block on a PostgreSQL lock.
const LOCK_QUEUE_BOUND: Duration = Duration::from_secs(10);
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

    /// Waits for `task` to block in PostgreSQL behind `blocker` (and not directly behind
    /// `skip_blocker`, when given), returning the blocked backend PID. Fails immediately if `task`
    /// finishes without blocking, or after `LOCK_QUEUE_BOUND` if it never queues on the lock.
    async fn wait_until_blocked<T>(
        &self,
        blocker: i32,
        skip_blocker: Option<i32>,
        task: &tokio::task::JoinHandle<T>,
        expected_query_fragment: &str,
        context: &str,
    ) -> i32 {
        let deadline = tokio::time::Instant::now() + LOCK_QUEUE_BOUND;
        let pattern = format!("%{expected_query_fragment}%");
        loop {
            assert!(
                !task.is_finished(),
                "{context}: request finished without blocking behind backend {blocker}"
            );
            let blocked: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock'
                   AND $1 = ANY(pg_blocking_pids(pid))
                   AND ($2::int4 IS NULL OR NOT ($2 = ANY(pg_blocking_pids(pid))))
                   AND query LIKE $3
                 LIMIT 1",
            )
            .bind(blocker)
            .bind(skip_blocker)
            .bind(&pattern)
            .fetch_optional(&self.pool)
            .await
            .unwrap();
            if let Some(pid) = blocked {
                return pid;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{context}: request never blocked behind backend {blocker} within {LOCK_QUEUE_BOUND:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
async fn vendor_finding_opens_a_task_that_closes_by_decision_with_a_note_when_no_fix_is_recorded() {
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
    // A decision with a note closes an open vendor finding task when no fix is recorded.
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
    let (status, refused) = fx
        .post(
            &format!("{TASKS}/{id}/fix"),
            json!({"workspaceId":fx.workspace,"memberId":"priya","documentId":"1","documentVersion":1}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    let (status, refused) = fx
        .post(
            &format!("{TASKS}/{id}/verify"),
            json!({"workspaceId":fx.workspace,"memberId":"priya"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    let (status, refused) = fx
        .post(
            &format!("{TASKS}/{id}/send-back"),
            json!({"workspaceId":fx.workspace,"memberId":"priya","reason":"Already decided."}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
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
    // Every role but the operator is refused the task routes.
    for (cookie, member, refused) in [
        (&reviewer, "auditor", StatusCode::FORBIDDEN),
        (&tester, "tester", StatusCode::FORBIDDEN),
        (&participant, "staff", StatusCode::FORBIDDEN),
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
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *hold)
        .await
        .unwrap();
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
    let reassign_pid = fx
        .wait_until_blocked(
            holder,
            None,
            &reassign,
            "pg_advisory_xact_lock",
            "reassignment waiting for subject lock",
        )
        .await;
    assert!(
        fx.finding_locked(&finding).await,
        "the reassignment never reached the finding"
    );
    // A close started now must queue behind the reassignment: finishing first would let the
    // reassignment open a second item for a finding whose item is already closed.
    let close = fx.post_later(
        format!("{TASKS}/{id}/close"),
        fx.closing("Closed while the owner changed."),
    );
    fx.wait_until_blocked(
        reassign_pid,
        Some(holder),
        &close,
        "vendor_findings",
        "close waiting for reassignment finding lock",
    )
    .await;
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
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *hold)
        .await
        .unwrap();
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
    let close_pid = fx
        .wait_until_blocked(
            holder,
            None,
            &close,
            "remediation_tasks",
            "close waiting for task lock",
        )
        .await;
    assert!(
        fx.finding_locked(&finding).await,
        "the close never locked the finding"
    );
    let mut reassignment = fx.opening("reassign", &finding);
    reassignment["ownerMemberId"] = json!("omar");
    let reassign = fx.post_later(TASKS.to_owned(), reassignment);
    fx.wait_until_blocked(
        close_pid,
        Some(holder),
        &reassign,
        "vendor_findings",
        "reassignment waiting for close finding lock",
    )
    .await;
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

async fn fixture_with_store() -> (Fixture, TempDir) {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name)
         VALUES ($1,'priya','Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let today = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(&pool)
        .await
        .unwrap();
    (
        Fixture {
            pool,
            app,
            workspace,
            operator,
            today,
        },
        root,
    )
}

async fn set_presets(pool: &PgPool, workspace: &str, member: &str, presets: &[Preset]) {
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
}

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    set_presets(pool, workspace, member, presets).await;
    cookie
}

#[allow(clippy::too_many_arguments)]
async fn upload_fix_document(
    app: &Router,
    workspace: &str,
    task_id: &str,
    member: &str,
    cookie: Option<&str>,
    request_id: &str,
    bytes: &[u8],
) -> (StatusCode, Value) {
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
    let path = format!(
        "{TASKS}/{task_id}/documents?workspaceId={workspace}&memberId={member}\
         &requestId={request_id}&title=Vendor%20addendum&classification=internal\
         &fileName=addendum.pdf&sha256={sha256}"
    );
    let mut request = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/pdf");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(bytes.to_vec())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn my_work_task_items(app: &Router, cookie: &str, task_id: &str) -> Vec<(String, Value)> {
    let (status, work) = call(app, "/api/my-work", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| {
        work["groups"][group]["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["kind"] == "remediation_task" && item["id"] == task_id)
            .map(|item| (group.to_owned(), item.clone()))
            .collect::<Vec<_>>()
    })
    .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_fix_replaces_sends_back_verifies_and_moves_through_my_work() {
    let (fx, _root) = fixture_with_store().await;
    set_presets(
        &fx.pool,
        &fx.workspace,
        "priya",
        &[Preset::ComplianceManager],
    )
    .await;
    let mona = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "mona",
        &[Preset::ComplianceManager],
    )
    .await;
    let cara = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "cara",
        &[Preset::Contributor],
    )
    .await;
    let (vendor, finding) = fx.vendor_with_finding("Cloud payroll").await;
    let mut open_body = fx.opening("open-vendor-fix", &finding);
    open_body["ownerMemberId"] = json!("cara");
    let (status, task) = fx.post(TASKS, open_body).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();

    // Before a fix is recorded, the assignee sees OpenCheck under the vendor; managers do not.
    let cara_items = my_work_task_items(&fx.app, &cara, &id).await;
    assert_eq!(cara_items.len(), 1, "{cara_items:?}");
    assert_eq!(cara_items[0].1["primaryAction"], "open_check");
    assert_eq!(cara_items[0].1["parentId"], vendor["id"]);
    assert_eq!(cara_items[0].1["revision"], Value::Null);
    assert_eq!(cara_items[0].1["checkId"], Value::Null);
    assert_eq!(cara_items[0].1["detail"], "Cloud payroll");
    assert!(
        my_work_task_items(&fx.app, &fx.operator, &id)
            .await
            .is_empty()
    );

    // 1. Assignee uploads and records the first fix document.
    let (status, doc1) = upload_fix_document(
        &fx.app,
        &fx.workspace,
        &id,
        "cara",
        Some(&cara),
        "fix-doc-1",
        b"%PDF-1.7 first addendum",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc1}");
    let (status, fixed) = call(
        &fx.app,
        &format!("{TASKS}/{id}/fix"),
        Some(&cara),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "cara",
            "documentId": doc1["document"]["id"],
            "documentVersion": doc1["version"]["version"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["status"], "fixed");
    assert_eq!(fixed["fixDocument"]["id"], doc1["document"]["id"]);
    assert_eq!(fixed["fixedBy"]["id"], "cara");
    assert_eq!(fixed["closedBy"], Value::Null);
    assert_eq!(fixed["closureNote"], Value::Null);
    assert_eq!(fixed["vendor"]["vendorId"], vendor["id"]);
    assert_eq!(fixed["vendor"]["vendorName"], "Cloud payroll");

    // Vendor detail reflects status = "fixed", assignee's row leaves, and verifiers see VerifyFix.
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["status"], "fixed", "{linked}");
    assert_eq!(linked["closureNote"], Value::Null, "{linked}");
    assert!(my_work_task_items(&fx.app, &cara, &id).await.is_empty());
    for verifier in [&fx.operator, &mona] {
        let items = my_work_task_items(&fx.app, verifier, &id).await;
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0].0, "waiting");
        assert_eq!(items[0].1["primaryAction"], "verify_fix");
        assert_eq!(items[0].1["parentId"], vendor["id"]);
        assert_eq!(items[0].1["revision"], Value::Null);
        assert_eq!(items[0].1["checkId"], Value::Null);
        assert_eq!(items[0].1["detail"], "Cloud payroll");
    }

    // Dual-closure conflict: decision-close is refused while a fix document is recorded.
    let (status, refused) = fx
        .post(
            &format!("{TASKS}/{id}/close"),
            fx.closing("Trying to bypass fix verification."),
        )
        .await;
    assert_eq!(
        (status, refused),
        (
            StatusCode::CONFLICT,
            json!({"error": "remediation_fix_recorded"})
        )
    );

    // 2. Assignee replaces the recorded fix before verification.
    let (status, doc2) = upload_fix_document(
        &fx.app,
        &fx.workspace,
        &id,
        "cara",
        Some(&cara),
        "fix-doc-2",
        b"%PDF-1.7 replaced addendum",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc2}");
    let (status, replaced) = call(
        &fx.app,
        &format!("{TASKS}/{id}/fix"),
        Some(&cara),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "cara",
            "documentId": doc2["document"]["id"],
            "documentVersion": doc2["version"]["version"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert_eq!(replaced["status"], "fixed");
    assert_eq!(replaced["fixDocument"]["id"], doc2["document"]["id"]);
    let replaced_kinds: Vec<&str> = replaced["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["kind"].as_str().unwrap())
        .collect();
    assert_eq!(replaced_kinds, ["assigned", "fixed", "fixed"]);
    assert_eq!(
        my_work_task_items(&fx.app, &fx.operator, &id).await.len(),
        1
    );

    // 3. Verifier sends the fix back: task returns to open and back to assignee's OpenCheck row.
    let (status, returned) = fx
        .post(
            &format!("{TASKS}/{id}/send-back"),
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "reason": "Upload the countersigned DPA addendum.",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{returned}");
    assert_eq!(returned["status"], "open");
    assert_eq!(returned["fixDocument"], Value::Null);
    assert_eq!(returned["fixedAt"], Value::Null);
    assert_eq!(returned["fixedBy"], Value::Null);
    let last = returned["history"].as_array().unwrap().last().unwrap();
    assert_eq!(last["kind"], "returned");
    assert_eq!(last["note"], "Upload the countersigned DPA addendum.");
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["status"], "open", "{linked}");
    assert!(
        my_work_task_items(&fx.app, &fx.operator, &id)
            .await
            .is_empty()
    );
    let cara_items = my_work_task_items(&fx.app, &cara, &id).await;
    assert_eq!(cara_items.len(), 1, "{cara_items:?}");
    assert_eq!(cara_items[0].1["primaryAction"], "open_check");

    // 4. Assignee re-fixes and another program manager verifies, closing the task via evidence.
    let (status, doc3) = upload_fix_document(
        &fx.app,
        &fx.workspace,
        &id,
        "cara",
        Some(&cara),
        "fix-doc-3",
        b"%PDF-1.7 countersigned addendum",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc3}");
    let (status, refixed) = call(
        &fx.app,
        &format!("{TASKS}/{id}/fix"),
        Some(&cara),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "cara",
            "documentId": doc3["document"]["id"],
            "documentVersion": doc3["version"]["version"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{refixed}");
    let (status, verified) = call(
        &fx.app,
        &format!("{TASKS}/{id}/verify"),
        Some(&mona),
        Some(json!({"workspaceId": fx.workspace, "memberId": "mona"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified");
    assert_eq!(verified["closedBy"], "evidence");
    assert_eq!(verified["closureNote"], Value::Null);
    assert_eq!(verified["verifiedBy"]["id"], "mona");
    assert_eq!(verified["selfVerified"], false);

    // Vendor detail reads verified with closureNote = null, and the task leaves My work entirely.
    let linked = &fx.read(&vendor).await["reviews"][0]["findings"][0]["remediation"];
    assert_eq!(linked["status"], "verified", "{linked}");
    assert_eq!(linked["closureNote"], Value::Null, "{linked}");
    for cookie in [&cara, &fx.operator, &mona] {
        assert!(my_work_task_items(&fx.app, cookie, &id).await.is_empty());
    }

    // Dual-closure conflict: decision-close is refused after fix verification.
    let (status, refused) = fx
        .post(
            &format!("{TASKS}/{id}/close"),
            fx.closing("Already verified."),
        )
        .await;
    assert_eq!(
        (status, refused),
        (
            StatusCode::CONFLICT,
            json!({"error": "remediation_conflict"})
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_fix_enforces_separation_of_duties_and_allows_solo_verifier() {
    let (fx, _root) = fixture_with_store().await;
    set_presets(
        &fx.pool,
        &fx.workspace,
        "priya",
        &[Preset::ComplianceManager],
    )
    .await;
    let mona = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "mona",
        &[Preset::ComplianceManager],
    )
    .await;
    let (_vendor, finding1) = fx.vendor_with_finding("SoD vendor one").await;
    let (status, task1) = fx.post(TASKS, fx.opening("open-sod-1", &finding1)).await;
    assert_eq!(status, StatusCode::OK, "{task1}");
    let id1 = task1["id"].as_str().unwrap().to_owned();
    let (status, doc1) = upload_fix_document(
        &fx.app,
        &fx.workspace,
        &id1,
        "priya",
        Some(&fx.operator),
        "sod-doc-1",
        b"%PDF-1.7 sod fix 1",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc1}");
    let (status, fixed1) = fx
        .post(
            &format!("{TASKS}/{id1}/fix"),
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "documentId": doc1["document"]["id"],
                "documentVersion": doc1["version"]["version"],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fixed1}");
    assert_eq!(fixed1["fixerMayVerify"], false);

    // While another program manager exists, the fixer cannot self-verify.
    let (status, refused) = fx
        .post(
            &format!("{TASKS}/{id1}/verify"),
            json!({"workspaceId": fx.workspace, "memberId": "priya"}),
        )
        .await;
    assert_eq!(
        (status, refused),
        (
            StatusCode::CONFLICT,
            json!({"error": "remediation_self_verification"})
        )
    );
    assert!(
        my_work_task_items(&fx.app, &fx.operator, &id1)
            .await
            .is_empty()
    );
    let mona_items = my_work_task_items(&fx.app, &mona, &id1).await;
    assert_eq!(mona_items.len(), 1);
    assert_eq!(mona_items[0].1["primaryAction"], "verify_fix");
    let (status, verified1) = call(
        &fx.app,
        &format!("{TASKS}/{id1}/verify"),
        Some(&mona),
        Some(json!({"workspaceId": fx.workspace, "memberId": "mona"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified1}");
    assert_eq!(verified1["selfVerified"], false);

    // When no other program manager exists, the fixer is allowed to self-verify.
    set_presets(&fx.pool, &fx.workspace, "mona", &[Preset::Contributor]).await;
    let (vendor2, finding2) = fx.vendor_with_finding("Solo vendor two").await;
    let (status, task2) = fx.post(TASKS, fx.opening("open-sod-2", &finding2)).await;
    assert_eq!(status, StatusCode::OK, "{task2}");
    let id2 = task2["id"].as_str().unwrap().to_owned();
    let (status, doc2) = upload_fix_document(
        &fx.app,
        &fx.workspace,
        &id2,
        "priya",
        Some(&fx.operator),
        "sod-doc-2",
        b"%PDF-1.7 solo fix 2",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc2}");
    let (status, fixed2) = fx
        .post(
            &format!("{TASKS}/{id2}/fix"),
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "documentId": doc2["document"]["id"],
                "documentVersion": doc2["version"]["version"],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fixed2}");
    assert_eq!(fixed2["fixerMayVerify"], true);
    let priya_items = my_work_task_items(&fx.app, &fx.operator, &id2).await;
    assert_eq!(priya_items.len(), 1, "{priya_items:?}");
    assert_eq!(priya_items[0].1["primaryAction"], "verify_fix");
    assert_eq!(priya_items[0].1["parentId"], vendor2["id"]);
    assert_eq!(priya_items[0].1["detail"], "Solo vendor two");

    let (status, verified2) = fx
        .post(
            &format!("{TASKS}/{id2}/verify"),
            json!({"workspaceId": fx.workspace, "memberId": "priya"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified2}");
    assert_eq!(verified2["status"], "verified");
    assert_eq!(verified2["selfVerified"], true);
    assert!(
        my_work_task_items(&fx.app, &fx.operator, &id2)
            .await
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_finding_fix_enforces_auth_roles_assignee_and_workspace_scope() {
    let (fx, _root) = fixture_with_store().await;
    set_presets(
        &fx.pool,
        &fx.workspace,
        "priya",
        &[Preset::ComplianceManager],
    )
    .await;
    let cara = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "cara",
        &[Preset::Contributor],
    )
    .await;
    let dan = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "dan",
        &[Preset::Contributor],
    )
    .await;
    let omar = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "omar",
        &[Preset::ControlOwner],
    )
    .await;
    let ada = sign_in_presets(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "ada",
        &[Preset::Administrator],
    )
    .await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "ruth", Role::Reviewer).await;
    let tester = sign_in(&fx.pool, &fx.app, &fx.workspace, "tara", Role::Tester).await;
    let participant = sign_in(&fx.pool, &fx.app, &fx.workspace, "paul", Role::Participant).await;

    let (_vendor, finding) = fx.vendor_with_finding("Scoped vendor").await;
    let mut open_body = fx.opening("open-scoped", &finding);
    open_body["ownerMemberId"] = json!("cara");
    let (status, task) = fx.post(TASKS, open_body).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();

    // 401 unauthenticated on upload, fix, verify, and send-back.
    let unauth = (
        StatusCode::UNAUTHORIZED,
        json!({"error": "sign_in_required"}),
    );
    assert_eq!(
        upload_fix_document(
            &fx.app,
            &fx.workspace,
            &id,
            "cara",
            None,
            "unauth-doc",
            b"%PDF-1.7 unauth",
        )
        .await,
        unauth
    );
    for (path, body) in [
        (
            format!("{TASKS}/{id}/fix"),
            json!({
                "workspaceId": fx.workspace,
                "memberId": "cara",
                "documentId": "1",
                "documentVersion": 1,
            }),
        ),
        (
            format!("{TASKS}/{id}/verify"),
            json!({"workspaceId": fx.workspace, "memberId": "priya"}),
        ),
        (
            format!("{TASKS}/{id}/send-back"),
            json!({"workspaceId": fx.workspace, "memberId": "priya", "reason": "No session."}),
        ),
    ] {
        assert_eq!(
            call(&fx.app, &path, None, Some(body)).await,
            unauth,
            "{path}"
        );
    }

    // 403 for unadmitted roles/presets on upload/fix.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for (member, cookie) in [
        ("ada", &ada),
        ("ruth", &reviewer),
        ("tara", &tester),
        ("paul", &participant),
    ] {
        assert_eq!(
            upload_fix_document(
                &fx.app,
                &fx.workspace,
                &id,
                member,
                Some(cookie),
                "denied-doc",
                b"%PDF-1.7 denied",
            )
            .await,
            wrong_role,
            "upload {member}"
        );
        assert_eq!(
            call(
                &fx.app,
                &format!("{TASKS}/{id}/fix"),
                Some(cookie),
                Some(json!({
                    "workspaceId": fx.workspace,
                    "memberId": member,
                    "documentId": "1",
                    "documentVersion": 1,
                })),
            )
            .await,
            wrong_role,
            "fix {member}"
        );
    }

    // Non-assignee upload/fix: narrow-scope non-assignees get 404, managers get 409.
    let not_found = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    for (member, cookie) in [("dan", &dan), ("omar", &omar)] {
        assert_eq!(
            upload_fix_document(
                &fx.app,
                &fx.workspace,
                &id,
                member,
                Some(cookie),
                "other-doc",
                b"%PDF-1.7 other",
            )
            .await,
            not_found,
            "upload {member}"
        );
        assert_eq!(
            call(
                &fx.app,
                &format!("{TASKS}/{id}/fix"),
                Some(cookie),
                Some(json!({
                    "workspaceId": fx.workspace,
                    "memberId": member,
                    "documentId": "1",
                    "documentVersion": 1,
                })),
            )
            .await,
            not_found,
            "fix {member}"
        );
    }
    let not_assignee = (
        StatusCode::CONFLICT,
        json!({"error": "remediation_not_assignee"}),
    );
    assert_eq!(
        upload_fix_document(
            &fx.app,
            &fx.workspace,
            &id,
            "priya",
            Some(&fx.operator),
            "manager-doc",
            b"%PDF-1.7 manager",
        )
        .await,
        not_assignee
    );
    assert_eq!(
        fx.post(
            &format!("{TASKS}/{id}/fix"),
            json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "documentId": "1",
                "documentVersion": 1,
            }),
        )
        .await,
        not_assignee
    );

    // Assignee records fix so verify/send-back role & cross-workspace checks hit a fixed task.
    let (status, doc) = upload_fix_document(
        &fx.app,
        &fx.workspace,
        &id,
        "cara",
        Some(&cara),
        "cara-doc",
        b"%PDF-1.7 valid fix",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc}");
    let (status, fixed) = call(
        &fx.app,
        &format!("{TASKS}/{id}/fix"),
        Some(&cara),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "cara",
            "documentId": doc["document"]["id"],
            "documentVersion": doc["version"]["version"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");

    // 403 for every role/preset lacking MANAGE_PROGRAM on verify and send-back.
    for (member, cookie) in [
        ("cara", &cara),
        ("dan", &dan),
        ("omar", &omar),
        ("ada", &ada),
        ("ruth", &reviewer),
        ("tara", &tester),
        ("paul", &participant),
    ] {
        assert_eq!(
            call(
                &fx.app,
                &format!("{TASKS}/{id}/verify"),
                Some(cookie),
                Some(json!({"workspaceId": fx.workspace, "memberId": member})),
            )
            .await,
            wrong_role,
            "verify {member}"
        );
        assert_eq!(
            call(
                &fx.app,
                &format!("{TASKS}/{id}/send-back"),
                Some(cookie),
                Some(json!({
                    "workspaceId": fx.workspace,
                    "memberId": member,
                    "reason": "Not permitted.",
                })),
            )
            .await,
            wrong_role,
            "send-back {member}"
        );
    }

    // 404 cross-workspace isolation on upload, fix, verify, and send-back (matching missing ID).
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let missing_id = "999999999";
    assert_eq!(
        upload_fix_document(
            &fx.app,
            &foreign_workspace,
            &id,
            "priya",
            Some(&foreign),
            "foreign-doc",
            b"%PDF-1.7 foreign",
        )
        .await,
        upload_fix_document(
            &fx.app,
            &foreign_workspace,
            missing_id,
            "priya",
            Some(&foreign),
            "foreign-doc",
            b"%PDF-1.7 foreign",
        )
        .await
    );
    for (suffix, body) in [
        (
            "fix",
            json!({
                "workspaceId": foreign_workspace,
                "memberId": "priya",
                "documentId": "1",
                "documentVersion": 1,
            }),
        ),
        (
            "verify",
            json!({"workspaceId": foreign_workspace, "memberId": "priya"}),
        ),
        (
            "send-back",
            json!({"workspaceId": foreign_workspace, "memberId": "priya", "reason": "Foreign."}),
        ),
    ] {
        let missing = call(
            &fx.app,
            &format!("{TASKS}/{missing_id}/{suffix}"),
            Some(&foreign),
            Some(body.clone()),
        )
        .await;
        assert_eq!(missing, not_found, "{suffix}");
        assert_eq!(
            call(
                &fx.app,
                &format!("{TASKS}/{id}/{suffix}"),
                Some(&foreign),
                Some(body),
            )
            .await,
            missing,
            "{suffix}"
        );
    }
    let (status, still_fixed) =
        call(&fx.app, &format!("{TASKS}/{id}"), Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{still_fixed}");
    assert_eq!(still_fixed["status"], "fixed");
}
