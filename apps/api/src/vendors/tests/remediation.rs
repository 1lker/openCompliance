use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use axum::body::to_bytes;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;
use crate::{
    capabilities::Preset, evidence_store::EvidenceStore,
    remediation_tasks::store::ONE_TASK_PER_VENDOR_FINDING,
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

    // The assignee reads the fix with its document's title. With program management added but not
    // the documents, the answer says that a document is linked.
    let read = async || {
        let (status, seen) = call(&fx.app, &format!("{TASKS}/{id}"), Some(&cara), None).await;
        assert_eq!(status, StatusCode::OK, "{seen}");
        let step = seen["history"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["kind"] == "fixed")
            .unwrap();
        [seen["fixDocument"].clone(), step["fixDocument"].clone()]
    };
    let named = read().await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Narrow', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'cara'",
    )
    .bind(&fx.workspace)
    .bind(json!([{"capability": "program_management", "reach": "workspace"}]))
    .execute(&fx.pool)
    .await
    .unwrap();
    for (full, link) in named.iter().zip(read().await) {
        assert!(full["title"].is_string() && link.get("title").is_none());
        assert_eq!(link["id"], full["id"]);
    }
    sqlx::query(
        "UPDATE workspace_members SET custom_role_id = NULL
         WHERE workspace_id = $1 AND member_id = 'cara'",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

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
