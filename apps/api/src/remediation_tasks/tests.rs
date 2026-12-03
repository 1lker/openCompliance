use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use open_compliance_api::google_workspace::{AccountObservation, Scope, SourceError};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{google, store as contract},
    members,
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ATTENTION: &str = "/api/workspace/readiness/needs-attention";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
}

async fn fixture() -> Fixture {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    Fixture {
        pool,
        app,
        workspace: access::random_token().unwrap(),
    }
}

impl Fixture {
    async fn login(
        &self,
        workspace: &str,
        member: &str,
        role: Role,
        check: Option<&str>,
    ) -> String {
        let code = access::issue_code(&self.pool, workspace, member, role, check)
            .await
            .unwrap();
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post("/api/session")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"code":code}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    async fn call(&self, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
        let request = match body {
            Some(body) => Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string())),
            None => Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty()),
        }
        .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Records one Google Workspace run for a tenant and returns its check ID.
    async fn google_run(
        &self,
        tenant: &str,
        finished: DateTime<Utc>,
        enforced: &[bool],
        error: Option<SourceError>,
    ) -> String {
        let accounts: Vec<String> = (1..=enforced.len()).map(|n| format!("{n}")).collect();
        let scope = Scope::new(tenant.into(), accounts.clone()).unwrap();
        let observations: Vec<AccountObservation> = accounts
            .iter()
            .zip(enforced)
            .filter(|(_, enforced)| error.is_none() || **enforced)
            .map(|(id, enforced)| AccountObservation {
                user_id: id.clone(),
                customer_id: tenant.into(),
                super_admin: true,
                suspended: false,
                archived: false,
                enrolled: true,
                enforced: *enforced,
            })
            .collect();
        let result = google::result(&scope, finished, finished, &observations, error);
        let mut tx = self.pool.begin().await.unwrap();
        let id = contract::record(&mut tx, &self.workspace, &result)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn digest(&self, check: &str, cookie: &str) -> String {
        let (status, review) = self
            .call(&format!("/api/checks/{check}/review"), cookie, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{review}");
        review["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

fn assignment(workspace: &str, request: &str, check: &str, owner: &str, due: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
           "checkId":check,"ownerMemberId":owner,"dueOn":due})
}

fn proof(workspace: &str, check: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","proofCheckId":check})
}

fn due_in(days: i64) -> String {
    (Utc::now() + Duration::days(days)).date_naive().to_string()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn google_failure_gets_a_task_and_an_exception_through_the_check_routes() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(2),
            &[true, false],
            None,
        )
        .await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer, Some(&failed)).await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let (status, read) = f
        .call(
            &format!("{route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["eligible"], true);
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (status, proposed) = f
        .call(&route, &operator, Some(json!({"workspaceId":w,"memberId":"operator","requestId":"propose",
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner","reason":"Hardware keys ship next month.",
            "expiresAt":expires})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exception = proposed["exception"]["id"].as_str().unwrap().to_owned();
    // A decision on an evidence revision that changed after the proposal is refused.
    sqlx::query(
        "UPDATE checks SET description = description || ' (edited)' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&w)
    .bind(&failed)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, stale) = f
        .call(
            &format!("{route}/{exception}/decision"),
            &reviewer,
            Some(json!({"workspaceId":w,
            "memberId":"reviewer","requestId":"decide-stale","evidenceRevisionDigest":digest,
            "decision":"approved","reason":"Compensating review is in place."})),
        )
        .await;
    assert_eq!(
        (status, stale["error"].as_str()),
        (StatusCode::CONFLICT, Some("revision_changed"))
    );
    sqlx::query(
        "UPDATE checks SET description = left(description, -9) WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&w)
    .bind(&failed)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, decided) = f
        .call(
            &format!("{route}/{exception}/decision"),
            &reviewer,
            Some(json!({"workspaceId":w,
            "memberId":"reviewer","requestId":"decide","evidenceRevisionDigest":digest,
            "decision":"approved","reason":"Compensating review is in place."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(decided["exception"]["state"], "approved");

    let due = due_in(14);
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &failed, "owner", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["provider"], "google_workspace");
    assert_eq!(task["checkId"], failed.as_str());
    assert_eq!(task["owner"]["id"], "owner");
    assert_eq!(task["dueOn"], due.as_str());
    assert_eq!(task["status"], "open");
    assert_eq!(task["unowned"], false);
    // The same request replays; a different due date for the same task is refused.
    assert_eq!(
        f.call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &failed, "owner", &due))
        )
        .await,
        (StatusCode::OK, task.clone())
    );
    let (status, _) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "later", &failed, "owner", &due_in(30))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, page) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(page["tasks"][0]["id"], task["id"]);

    // A passing check is not a failure to remediate.
    let passed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[true, true],
            None,
        )
        .await;
    let (status, body) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "passed", &passed, "owner", &due)),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn exception_without_expiry_is_refused() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let base = json!({"workspaceId":w,"memberId":"operator","requestId":"no-expiry",
        "evidenceRevisionDigest":digest,"ownerMemberId":"owner","reason":"Pending vendor fix."});
    let (status, _) = f.call(&route, &operator, Some(base.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut past = base.clone();
    past["requestId"] = json!("past-expiry");
    past["expiresAt"] = json!((Utc::now() - Duration::days(1)).to_rfc3339());
    let (status, _) = f.call(&route, &operator, Some(past)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM check_exception_proposals WHERE workspace_id = $1",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn expired_exception_on_a_failing_check_returns_to_attention_until_renewed() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer, Some(&failed)).await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (_, proposed) = f
        .call(&route, &operator, Some(json!({"workspaceId":w,"memberId":"operator","requestId":"first",
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner","reason":"Vendor fix scheduled.",
            "expiresAt":expires})))
        .await;
    let first = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let decide = |request: &str| {
        json!({"workspaceId":w,"memberId":"reviewer","requestId":request,
               "evidenceRevisionDigest":digest,"decision":"approved","reason":"Accepted for the period."})
    };
    let (status, _) = f
        .call(
            &format!("{route}/{first}/decision"),
            &reviewer,
            Some(decide("first")),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 0);

    // Move the approved 30-day exception past its expiry by the database clock.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '31 days', expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(first.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    let expired = &attention["groups"]["expiredExceptions"];
    assert_eq!(expired["total"], 1, "{attention}");
    assert_eq!(expired["rows"][0]["recordKind"], "exception");
    assert_eq!(expired["rows"][0]["id"], first.as_str());
    assert_eq!(expired["rows"][0]["ownerMemberId"], "owner");
    let (_, read) = f
        .call(
            &format!("{route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(read["exception"]["state"], "expired");

    // A renewal is a new proposal; the expired exception keeps its decision.
    let renewal = json!({"workspaceId":w,"memberId":"operator","requestId":"renew",
        "evidenceRevisionDigest":digest,"ownerMemberId":"owner","reason":"Vendor fix slipped.",
        "expiresAt":expires,"renewsExceptionId":first});
    let (status, renewed) = f.call(&route, &operator, Some(renewal)).await;
    assert_eq!(status, StatusCode::CREATED, "{renewed}");
    let second = renewed["exception"]["id"].as_str().unwrap().to_owned();
    assert_eq!(renewed["exception"]["renewsExceptionId"], first.as_str());
    assert_eq!(renewed["exception"]["state"], "pending");
    let kept: String = sqlx::query_scalar(
        "SELECT decision::text FROM check_exception_decisions WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&w)
    .bind(first.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(kept, "approved");
    // Pending is not excepted; the item stays in attention until the renewal is approved.
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 1);
    let (status, _) = f
        .call(
            &format!("{route}/{second}/decision"),
            &reviewer,
            Some(decide("second")),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 0);
    // The renewed exception cannot be renewed twice.
    let again = json!({"workspaceId":w,"memberId":"operator","requestId":"renew-again",
        "evidenceRevisionDigest":digest,"ownerMemberId":"owner","reason":"Again.",
        "expiresAt":expires,"renewsExceptionId":first});
    let (status, _) = f.call(&route, &operator, Some(again)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn incomplete_run_never_closes_a_task() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let now = Utc::now();
    let failed = f
        .google_run(
            "C03northwind",
            now - Duration::hours(3),
            &[true, false],
            None,
        )
        .await;
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &failed, "operator", &due_in(7))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let id = task["id"].as_str().unwrap().to_owned();
    let route = format!("/api/remediations/{id}/proof");
    // A later run that stopped early: every returned account passes, coverage is partial.
    let partial = f
        .google_run(
            "C03northwind",
            now - Duration::hours(2),
            &[true, true],
            Some(SourceError::RateLimited),
        )
        .await;
    let (status, body) = f.call(&route, &operator, Some(proof(&w, &partial))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("invalid_remediation_proof"))
    );
    // A complete passing run of another tenant is not the same subject.
    let other = f
        .google_run("C04contoso", now - Duration::hours(2), &[true, true], None)
        .await;
    let (status, _) = f.call(&route, &operator, Some(proof(&w, &other))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, open) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(open["tasks"][0]["status"], "open");
    assert_eq!(open["tasks"][0]["proofCandidate"], Value::Null);
    // A later complete passing run of the same tenant closes it with both runs linked.
    let passed = f
        .google_run(
            "C03northwind",
            now - Duration::hours(1),
            &[true, true],
            None,
        )
        .await;
    let (_, open) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(
        open["tasks"][0]["proofCandidate"]["checkId"],
        passed.as_str()
    );
    let (status, closed) = f.call(&route, &operator, Some(proof(&w, &passed))).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "verified");
    assert_eq!(closed["checkId"], failed.as_str());
    assert_eq!(closed["proofCheckId"], passed.as_str());
    assert_eq!(closed["verifiedBy"]["id"], "operator");
    // A failed check from before the failure is never proof either.
    let earlier = f
        .google_run("C05fabrikam", now - Duration::hours(5), &[true], None)
        .await;
    let later_failure = f
        .google_run("C05fabrikam", now - Duration::hours(4), &[false], None)
        .await;
    let (_, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "assign-2",
                &later_failure,
                "operator",
                &due_in(7),
            )),
        )
        .await;
    let (status, _) = f
        .call(
            &format!("/api/remediations/{}/proof", task["id"].as_str().unwrap()),
            &operator,
            Some(proof(&w, &earlier)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn removed_owner_flags_the_task_as_unowned() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let (status, _) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "past", &failed, "owner", &due_in(-1))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &failed, "owner", &due_in(0))),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // The due day passes by the database clock.
    sqlx::query("UPDATE remediation_tasks SET due_on = due_on - 1 WHERE workspace_id = $1")
        .bind(&w)
        .execute(&f.pool)
        .await
        .unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    members::store::deactivate(&mut tx, &w, "owner", "operator")
        .await
        .ok()
        .unwrap();
    tx.commit().await.unwrap();
    let (_, page) = f.call("/api/remediations", &operator, None).await;
    let task = &page["tasks"][0];
    assert_eq!(task["owner"], Value::Null);
    assert_eq!(task["unowned"], true);
    assert_eq!(task["overdue"], true);
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    let task_id = task["id"].as_str().unwrap();
    let unowned = &attention["groups"]["missingOwners"]["rows"];
    assert!(
        unowned
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["recordKind"] == "remediation"
                && row["id"] == task_id
                && row["ownerMemberId"] == Value::Null
                && row["ownerActive"] == false)
    );
    let overdue = &attention["groups"]["overdueRemediations"];
    assert_eq!(overdue["total"], 1, "{attention}");
    assert_eq!(overdue["rows"][0]["id"], task_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn remediation_routes_refuse_other_roles_and_workspaces() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let foreign_workspace = access::random_token().unwrap();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let reviewer = f.login(&w, "reviewer", Role::Reviewer, Some(&failed)).await;
    let participant = f.login(&w, "participant", Role::Participant, None).await;
    let tester = f.login(&w, "tester", Role::Tester, None).await;
    let foreign = f
        .login(&foreign_workspace, "operator", Role::Operator, None)
        .await;
    let due = due_in(7);
    let (_, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &failed, "operator", &due)),
        )
        .await;
    let id = task["id"].as_str().unwrap().to_owned();
    let passed = f
        .google_run("C03northwind", Utc::now(), &[true], None)
        .await;
    // An engagement reviewer and a tester are refused; evidence routes do not exist for a participant.
    for (cookie, member, refused) in [
        (&reviewer, "reviewer", StatusCode::FORBIDDEN),
        (&tester, "tester", StatusCode::FORBIDDEN),
        (&participant, "participant", StatusCode::NOT_FOUND),
    ] {
        let mut body = assignment(&w, "other", &failed, "operator", &due);
        body["memberId"] = json!(member);
        assert_eq!(
            f.call("/api/remediations", cookie, Some(body)).await.0,
            refused,
            "{member}"
        );
        let mut body = proof(&w, &passed);
        body["memberId"] = json!(member);
        assert_eq!(
            f.call(&format!("/api/remediations/{id}/proof"), cookie, Some(body))
                .await
                .0,
            refused,
            "{member}"
        );
        assert_eq!(
            f.call("/api/remediations", cookie, None).await.0,
            refused,
            "{member}"
        );
    }
    let (_, open) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(open["tasks"][0]["status"], "open");
    // A participant can neither propose nor decide an exception.
    let digest = f.digest(&failed, &operator).await;
    let (status, _) = f
        .call(&format!("/api/checks/{failed}/exceptions"), &participant, Some(json!({"workspaceId":w,
            "memberId":"participant","requestId":"p","evidenceRevisionDigest":digest,"ownerMemberId":"operator",
            "reason":"No.","expiresAt":(Utc::now() + Duration::days(1)).to_rfc3339()})))
        .await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{status}"
    );
    let (status, _) = f
        .call(&format!("/api/checks/{failed}/exceptions/1/decision"), &participant, Some(json!({"workspaceId":w,
            "memberId":"participant","requestId":"d","evidenceRevisionDigest":digest,"decision":"approved","reason":"No."})))
        .await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{status}"
    );
    // Another workspace sees nothing and cannot write to this one.
    let (_, page) = f.call("/api/remediations", &foreign, None).await;
    assert_eq!(page["tasks"], json!([]));
    let mut body = assignment(&w, "foreign", &failed, "operator", &due);
    body["workspaceId"] = json!(foreign_workspace);
    let (status, _) = f.call("/api/remediations", &foreign, Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut body = proof(&foreign_workspace, &passed);
    body["memberId"] = json!("operator");
    let (status, _) = f
        .call(
            &format!("/api/remediations/{id}/proof"),
            &foreign,
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &foreign_workspace,
                "x",
                &failed,
                "operator",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn earlier_github_tasks_and_exceptions_keep_their_records_in_the_shared_model() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    // Rows as the GitHub scheduled-check writers record them, through the earlier table names.
    let task: i64 = sqlx::query_scalar(
        "WITH schedule AS (
             INSERT INTO github_check_schedules (workspace_id, installation_id, repository_id, start_at,
                                                 interval_hours, enabled, next_due_at)
             VALUES ($1, 7, 61, statement_timestamp() - interval '2 days', 24, true, statement_timestamp())
             RETURNING workspace_id),
         c AS (
             INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             SELECT $1, 'github-approval-' || md5($1) || md5($1 || 'x'), 'Change approval', 'Fixture',
                    'northwind/api', statement_timestamp() - interval '1 day', 'failed', 'rule'
             FROM schedule RETURNING id),
         run AS (
             INSERT INTO github_scheduled_check_runs (workspace_id, id, installation_id, repository_id, due_at,
                                                      window_from, rule_version, outcome, complete)
             SELECT $1, 1, 7, 61, statement_timestamp() - interval '1 day',
                    statement_timestamp() - interval '2 days', 'v1', 'failed', true
             FROM schedule RETURNING id),
         link AS (
             INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             SELECT $1, run.id, c.id FROM run, c RETURNING run_id, check_id)
         INSERT INTO github_remediations (workspace_id, failure_run_id, failure_check_id, owner_member_id,
                                          opened_by, assigned_by)
         SELECT $1, run_id, check_id, 'owner', 'operator', 'operator' FROM link RETURNING id",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_remediation_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner')",
    )
    .bind(&w)
    .bind(task)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, legacy) = f.call("/api/remediations/github", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{legacy}");
    assert_eq!(legacy["tasks"][0]["id"], task.to_string());
    assert_eq!(legacy["tasks"][0]["history"][0]["kind"], "assigned");
    let (_, page) = f.call("/api/remediations", &operator, None).await;
    let shared = &page["tasks"][0];
    assert_eq!(shared["id"], task.to_string());
    assert_eq!(shared["provider"], "github");
    assert_eq!(shared["owner"]["id"], "owner");
    assert_eq!(shared["dueOn"], Value::Null);
    assert_eq!(shared["overdue"], false);
    // GitHub scheduled-check tasks keep their own proof: a later scheduled run.
    let check = shared["checkId"].as_str().unwrap().to_owned();
    let (status, _) = f
        .call(
            &format!("/api/remediations/{task}/proof"),
            &operator,
            Some(proof(&w, &check)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}
