use tokio::task::JoinHandle;

use super::*;
use crate::connector_contract::exception_coverage;

const COVERED: &str = "SELECT covered_check_id FROM check_exception_coverage
     WHERE workspace_id = $1 ORDER BY covered_check_id";

/// Whether a transaction waits for the coverage lock of the subject of `check`.
const WAITING: &str = "SELECT EXISTS (
         SELECT 1 FROM pg_locks waiting,
              LATERAL (SELECT hashtextextended(jsonb_build_array(
                  'exception-coverage'::text, $1::text, check_exception_subject($1, $2))::text, 0) AS key) subject
         WHERE waiting.locktype = 'advisory' AND NOT waiting.granted
           AND waiting.database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND waiting.classid = ((subject.key >> 32) & 4294967295)::oid
           AND waiting.objid = (subject.key & 4294967295)::oid
     )";

impl Fixture {
    async fn coverage_rows(&self) -> Vec<String> {
        sqlx::query_scalar(COVERED)
            .bind(&self.workspace)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    /// Waits until `task` has finished or waits for the coverage lock of the subject of `check`.
    async fn finished_or_waiting<T>(&self, check: &str, task: &JoinHandle<T>) {
        for _ in 0..200 {
            let waiting: bool = sqlx::query_scalar(WAITING)
                .bind(&self.workspace)
                .bind(check)
                .fetch_one(&self.pool)
                .await
                .unwrap();
            if waiting || task.is_finished() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the second transaction neither finished nor waited");
    }

    /// Records a run in its own transaction, in the background.
    fn record_later(
        &self,
        tenant: &str,
        finished: DateTime<Utc>,
        enforced: &[bool],
    ) -> JoinHandle<String> {
        let (pool, workspace) = (self.pool.clone(), self.workspace.clone());
        let result = google_result(tenant, finished, enforced, None);
        tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            let id = contract::record(&mut tx, &workspace, &result)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            id
        })
    }

    /// Sends a request in the background.
    fn send_later(
        &self,
        path: String,
        cookie: String,
        body: Value,
    ) -> JoinHandle<(StatusCode, Value)> {
        let app = self.app.clone();
        tokio::spawn(async move {
            let request = Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        })
    }

    /// The database clock moved by `minutes`.
    async fn database_time(&self, minutes: i32) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT statement_timestamp() + make_interval(mins => $1)")
            .bind(minutes)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// Proposes a 30-day exception on `check` and returns its ID, still waiting for a decision.
async fn pending_exception(f: &Fixture, check: &str, operator: &str) -> i64 {
    let digest = f.digest(check, operator).await;
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, proposed) = f
        .call(
            &format!("/api/checks/{check}/exceptions"),
            operator,
            Some(json!({"workspaceId":f.workspace,"memberId":"operator",
                "requestId":format!("propose-{}", &check[check.len() - 12..]),"evidenceRevisionDigest":digest,
                "ownerMemberId":"owner","reason":"Hardware keys ship next month.","expiresAt":expires})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    proposed["exception"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_run_recorded_while_an_approval_commits_is_covered_whichever_commits_first() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();

    // The approval is written first; the run finishes after it and arrives before it commits.
    let excepted = f
        .google_run("C03northwind", now - Duration::hours(10), &[false], None)
        .await;
    let exception = pending_exception(&f, &excepted, &operator).await;
    let mut approving = f.pool.begin().await.unwrap();
    exception_coverage::lock_subject(&mut approving, &w, &excepted)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
             (workspace_id, check_id, exception_id, decision, reason, decided_by_member_id, request_id, decided_at)
         VALUES ($1, $2, $3, 'approved', 'Compensating review is in place.', 'reviewer', 'approve',
                 statement_timestamp() - interval '1 minute')",
    )
    .bind(&w)
    .bind(&excepted)
    .bind(exception)
    .execute(&mut *approving)
    .await
    .unwrap();
    exception_coverage::record_after_approval(&mut approving, &w, &excepted)
        .await
        .unwrap();
    let recording = f.record_later("C03northwind", Utc::now(), &[false]);
    f.finished_or_waiting(&excepted, &recording).await;
    approving.commit().await.unwrap();
    let run_after_approval = recording.await.unwrap();

    // The run is recorded first; the approval goes through the decision route while the run is
    // uncommitted. The connector's clock runs ahead, so the run finished after the decision.
    let excepted_later = f
        .google_run("C04contoso", now - Duration::hours(10), &[false], None)
        .await;
    let reviewer = f
        .login(&w, "reviewer", Role::Reviewer, Some(&excepted_later))
        .await;
    let exception_later = pending_exception(&f, &excepted_later, &operator).await;
    let digest = f.digest(&excepted_later, &operator).await;
    let mut recording = f.pool.begin().await.unwrap();
    let run_before_approval = contract::record(
        &mut recording,
        &w,
        &google_result("C04contoso", f.database_time(2).await, &[false], None),
    )
    .await
    .unwrap();
    let deciding = f.send_later(
        format!("/api/checks/{excepted_later}/exceptions/{exception_later}/decision"),
        reviewer,
        json!({"workspaceId":w,"memberId":"reviewer","requestId":"decide","evidenceRevisionDigest":digest,
               "decision":"approved","reason":"Compensating review is in place."}),
    );
    f.finished_or_waiting(&excepted_later, &deciding).await;
    recording.commit().await.unwrap();
    let (status, decided) = deciding.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{decided}");

    let mut expected = vec![run_after_approval, run_before_approval];
    expected.sort();
    assert_eq!(f.coverage_rows().await, expected);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_complete_pass_before_a_later_failure_ends_coverage_whichever_commits_first() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let mut later_failures = Vec::new();
    for tenant in ["C03northwind", "C04contoso"] {
        let excepted = f
            .google_run(tenant, now - Duration::hours(10), &[false], None)
            .await;
        let reviewer = f
            .login(&w, "reviewer", Role::Reviewer, Some(&excepted))
            .await;
        f.exception(&excepted, &operator, &reviewer, Some("approved"), 9)
            .await;
        let pass = now - Duration::hours(3);
        let failure = now - Duration::hours(2);
        if tenant == "C03northwind" {
            // The later failure is recorded first and is covered until the pass commits.
            let mut failing = f.pool.begin().await.unwrap();
            let run = contract::record(
                &mut failing,
                &w,
                &google_result(tenant, failure, &[false], None),
            )
            .await
            .unwrap();
            let passing = f.record_later(tenant, pass, &[true]);
            f.finished_or_waiting(&excepted, &passing).await;
            failing.commit().await.unwrap();
            passing.await.unwrap();
            later_failures.push(run);
        } else {
            // The pass is recorded first; the later failure arrives before it commits.
            let mut passing = f.pool.begin().await.unwrap();
            contract::record(
                &mut passing,
                &w,
                &google_result(tenant, pass, &[true], None),
            )
            .await
            .unwrap();
            let failing = f.record_later(tenant, failure, &[false]);
            f.finished_or_waiting(&excepted, &failing).await;
            passing.commit().await.unwrap();
            later_failures.push(failing.await.unwrap());
        }
    }
    // Neither later failure is covered: a complete pass lies between the decision and it.
    assert_eq!(f.coverage_rows().await, Vec::<String>::new());
    for run in &later_failures {
        let digest = f.digest(run, &operator).await;
        let (status, read) = f
            .call(
                &format!("/api/checks/{run}/exceptions?evidenceRevisionDigest={digest}"),
                &operator,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["coveredBy"], Value::Null);
    }
}
