use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use open_compliance_google_workspace::{AccountObservation, Scope, SourceError};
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
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
        let code = crate::members::codes::issue_code(&self.pool, workspace, member, role, check)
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
        record_google_run(
            &self.pool,
            &self.workspace,
            tenant,
            finished,
            enforced,
            error,
        )
        .await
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

/// Records one Google Workspace run of `workspace` and returns its check ID; the tests of other
/// modules use it to get a failed check.
pub(crate) async fn record_google_run(
    pool: &PgPool,
    workspace: &str,
    tenant: &str,
    finished: DateTime<Utc>,
    enforced: &[bool],
    error: Option<SourceError>,
) -> String {
    let result = google_result(tenant, finished, enforced, error);
    let mut tx = pool.begin().await.unwrap();
    let id = contract::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
    id
}

/// One Google Workspace run for a tenant: each account enforces 2-Step Verification or not.
fn google_result(
    tenant: &str,
    finished: DateTime<Utc>,
    enforced: &[bool],
    error: Option<SourceError>,
) -> crate::connector_contract::CheckResult {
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
            primary_email: None,
            name: None,
        })
        .collect();
    google::result(&scope, finished, finished, &observations, error)
}

fn assignment(workspace: &str, request: &str, check: &str, owner: &str, due: &str) -> Value {
    opening(workspace, request, "connector_check", check, owner, due)
}

fn opening(
    workspace: &str,
    request: &str,
    kind: &str,
    source: &str,
    owner: &str,
    due: &str,
) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
           "sourceKind":kind,"sourceId":source,"ownerMemberId":owner,"severity":"high","dueOn":due,
           "dueReason":"Agreed with the owner."})
}

fn fix(workspace: &str, document: &str, version: i32) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","documentId":document,"documentVersion":version})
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
    let approver = f.login(&w, "approver", Role::Operator, None).await;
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
        .call(
            &route,
            &operator,
            Some(
                json!({"workspaceId":w,"memberId":"operator","requestId":"propose",
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Hardware keys ship next month.",
            "expiresAt":expires}),
            ),
        )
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
            &approver,
            Some(json!({"workspaceId":w,
            "memberId":"approver","requestId":"decide-stale","evidenceRevisionDigest":digest,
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
            &approver,
            Some(json!({"workspaceId":w,
            "memberId":"approver","requestId":"decide","evidenceRevisionDigest":digest,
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
        "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Pending vendor fix."});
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
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let expires = (Utc::now() + Duration::days(30)).to_rfc3339();
    let (_, proposed) = f
        .call(
            &route,
            &operator,
            Some(
                json!({"workspaceId":w,"memberId":"operator","requestId":"first",
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Vendor fix scheduled.",
            "expiresAt":expires}),
            ),
        )
        .await;
    let first = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let decide = |request: &str| {
        json!({"workspaceId":w,"memberId":"approver","requestId":request,
               "evidenceRevisionDigest":digest,"decision":"approved","reason":"Accepted for the period."})
    };
    let (status, _) = f
        .call(
            &format!("{route}/{first}/decision"),
            &approver,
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
        "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Vendor fix slipped.",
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
            &approver,
            Some(decide("second")),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 0);
    // The renewed exception cannot be renewed twice.
    let again = json!({"workspaceId":w,"memberId":"operator","requestId":"renew-again",
        "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Again.",
        "expiresAt":expires,"renewsExceptionId":first});
    let (status, _) = f.call(&route, &operator, Some(again)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_a_later_complete_passing_run_of_the_subject_closes_a_task() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let now = Utc::now();
    let failed = f
        .google_run(
            "C03northwind",
            now - Duration::hours(6),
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
    let state = || async {
        let (_, page) = f.call("/api/remediations", &operator, None).await;
        let task = page["tasks"][0].clone();
        assert_eq!(task["id"], id.as_str());
        (task["status"].clone(), task["proofCheckId"].clone())
    };
    let open = (json!("open"), Value::Null);
    // A later run that stopped early: every returned account passes, coverage is partial.
    f.google_run(
        "C03northwind",
        now - Duration::hours(5),
        &[true, true],
        Some(SourceError::RateLimited),
    )
    .await;
    assert_eq!(state().await, open);
    // A complete passing run of another tenant is not the same subject.
    f.google_run("C04contoso", now - Duration::hours(5), &[true, true], None)
        .await;
    assert_eq!(state().await, open);
    // A later complete run of the same tenant that still fails proves nothing.
    f.google_run(
        "C03northwind",
        now - Duration::hours(4),
        &[true, false],
        None,
    )
    .await;
    assert_eq!(state().await, open);
    // A partial run is never proof, even when its check reads passed.
    let partial = f
        .google_run(
            "C03northwind",
            now - Duration::hours(3),
            &[true],
            Some(SourceError::RateLimited),
        )
        .await;
    sqlx::query("UPDATE checks SET status = 'passed' WHERE workspace_id = $1 AND id = $2")
        .bind(&w)
        .bind(&partial)
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(state().await, open);
    // The due day passes; the open task is overdue.
    sqlx::query("UPDATE remediation_tasks SET due_on = due_on - 30 WHERE workspace_id = $1")
        .bind(&w)
        .execute(&f.pool)
        .await
        .unwrap();
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["overdueRemediations"]["total"], 1);
    // A later complete passing run of the same tenant closes it with both runs linked, and the
    // task reads fixed everywhere: not overdue, not in attention, not in the owner's work.
    let passed = f
        .google_run(
            "C03northwind",
            now - Duration::hours(1),
            &[true, true],
            None,
        )
        .await;
    assert_eq!(state().await, (json!("verified"), json!(passed)));
    let (_, page) = f.call("/api/remediations", &operator, None).await;
    let closed = &page["tasks"][0];
    assert_eq!(closed["closedBy"], "run");
    assert_eq!(closed["checkId"], failed.as_str());
    assert_eq!(closed["overdue"], false);
    assert_eq!(closed["verifiedBy"], Value::Null);
    assert_eq!(closed["verifiedAt"], closed["proofCheckedAt"]);
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["overdueRemediations"]["total"], 0);
    let (_, work) = f.call("/api/my-work", &operator, None).await;
    assert!(
        !work.to_string().contains(&format!("\"id\":\"{id}\"")),
        "{work}"
    );
    // An automated source never closes by a recorded fix.
    let (status, body) = f
        .call(
            &format!("/api/remediations/{id}/fix"),
            &operator,
            Some(fix(&w, "1", 1)),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
    // A passing run from before the failure is never proof either.
    f.google_run("C05fabrikam", now - Duration::hours(5), &[true], None)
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
    assert_eq!(task["status"], "open", "{task}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_later_failing_run_of_the_same_rule_and_target_belongs_to_the_open_task() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    f.login(&w, "second", Role::Operator, None).await;
    let now = Utc::now();
    let monday = f
        .google_run("C03northwind", now - Duration::hours(5), &[false], None)
        .await;
    let due = due_in(7);
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &monday, "owner", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let tuesday = f
        .google_run("C03northwind", now - Duration::hours(4), &[false], None)
        .await;
    let (_, on_tuesday) = f
        .call(
            &format!("/api/remediations?checkId={tuesday}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(
        on_tuesday["tasks"].as_array().unwrap().len(),
        1,
        "{on_tuesday}"
    );
    assert_eq!(on_tuesday["tasks"][0]["id"], task["id"]);
    let (_, by_source) = f
        .call(
            &format!("/api/remediations?sourceKind=connector_check&sourceId={tuesday}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(by_source["tasks"][0]["id"], task["id"]);
    // Assigning on the later run returns the same task; its owner and due date stay.
    let (status, same) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "again", &tuesday, "owner", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(
        (&same["id"], &same["owner"]["id"]),
        (&task["id"], &json!("owner"))
    );
    let (status, body) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "sooner", &tuesday, "owner", &due_in(3))),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("due_date_fixed"))
    );
    // A new owner is a reassignment of the same task, read back in its history.
    let (status, moved) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "move", &tuesday, "second", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["id"], task["id"]);
    let history = moved["history"].as_array().unwrap();
    assert_eq!(history.len(), 2, "{moved}");
    assert_eq!(
        history
            .iter()
            .map(|entry| (
                entry["kind"].clone(),
                entry["actor"]["id"].clone(),
                entry["owner"]["id"].clone()
            ))
            .collect::<Vec<_>>(),
        vec![
            (json!("assigned"), json!("operator"), json!("owner")),
            (json!("assigned"), json!("operator"), json!("second")),
        ]
    );
    let (_, all) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(all["tasks"].as_array().unwrap().len(), 1);
    // Once a later complete run passes, the next failure is a new problem with its own task,
    // and the fixed runs take no task.
    f.google_run("C03northwind", now - Duration::hours(3), &[true], None)
        .await;
    let wednesday = f
        .google_run("C03northwind", now - Duration::hours(2), &[false], None)
        .await;
    let (status, body) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "old", &tuesday, "owner", &due)),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
    let (status, next) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "next", &wednesday, "owner", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert_ne!(next["id"], task["id"]);
    assert_eq!(next["status"], "open");
    let (_, on_wednesday) = f
        .call(
            &format!("/api/remediations?checkId={wednesday}"),
            &operator,
            None,
        )
        .await;
    let statuses: Vec<_> = on_wednesday["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["status"].clone())
        .collect();
    assert_eq!(statuses, vec![json!("open"), json!("verified")]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn expired_exception_leaves_attention_only_after_a_later_complete_pass() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let now = Utc::now();
    let failed = f
        .google_run("C03northwind", now - Duration::hours(4), &[false], None)
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let (_, proposed) = f
        .call(
            &route,
            &operator,
            Some(
                json!({"workspaceId":w,"memberId":"operator","requestId":"first",
            "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Vendor fix scheduled.",
            "expiresAt":(Utc::now() + Duration::days(30)).to_rfc3339()}),
            ),
        )
        .await;
    let first = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, _) = f
        .call(&format!("{route}/{first}/decision"), &approver, Some(json!({"workspaceId":w,
            "memberId":"approver","requestId":"d","evidenceRevisionDigest":digest,"decision":"approved",
            "reason":"Accepted."})))
        .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE check_exception_proposals SET proposed_at = statement_timestamp() - interval '31 days',
             expires_at = statement_timestamp() - interval '1 day' WHERE workspace_id = $1",
    )
    .bind(&w)
    .execute(&f.pool)
    .await
    .unwrap();
    let expired = || async {
        let (_, attention) = f.call(ATTENTION, &operator, None).await;
        attention["groups"]["expiredExceptions"]["total"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(expired().await, 1);
    f.google_run("C03northwind", now - Duration::hours(3), &[false], None)
        .await;
    assert_eq!(expired().await, 1, "a later complete failing run");
    f.google_run(
        "C03northwind",
        now - Duration::hours(2),
        &[true, true],
        Some(SourceError::RateLimited),
    )
    .await;
    assert_eq!(expired().await, 1, "a later partial run");
    f.google_run("C03northwind", now - Duration::hours(1), &[true], None)
        .await;
    assert_eq!(expired().await, 0, "a later complete passing run");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn findings_and_noted_exceptions_close_only_with_fix_evidence() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "tester", Role::Tester, None).await;
    let finding: String = sqlx::query_scalar(
        "INSERT INTO external_findings (workspace_id, created_by_member_id, request_id, title, scope,
                                        tester_member_id, remediation_owner_member_id)
         VALUES ($1, 'operator', 'f1', 'Public storage bucket', 'Production', 'tester', 'operator')
         RETURNING id",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let due = due_in(7);
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "finding",
                "external_finding",
                &finding,
                "operator",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["sourceKind"], "external_finding");
    assert_eq!(task["sourceId"], finding.as_str());
    assert_eq!(task["title"], "Public storage bucket");
    assert_eq!(task["checkId"], Value::Null);
    assert_eq!(task["status"], "open");
    let (_, again) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "finding-2",
                "external_finding",
                &finding,
                "operator",
                &due,
            )),
        )
        .await;
    assert_eq!(again["id"], task["id"]);
    let id = task["id"].as_str().unwrap().to_owned();
    let route = format!("/api/remediations/{id}/fix");
    // The owner's word is not enough: the fix needs a document version of this workspace.
    let (status, _) = f
        .call(&route, &operator, Some(fix(&w, "999999999", 1)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let document: i64 = sqlx::query_scalar(
        "WITH document AS (
             INSERT INTO evidence_documents (workspace_id, title, classification, owner_member_id,
                                             created_by_member_id, request_id)
             VALUES ($1, 'Bucket policy change', 'internal', 'operator', 'operator', 'doc')
             RETURNING id)
         INSERT INTO evidence_document_versions (workspace_id, document_id, version, content_digest, size_bytes,
                                                 content_type, file_name, uploaded_by_member_id, request_id)
         SELECT $1, id, 1, repeat('a', 64), 10, 'text/plain', 'policy.txt', 'operator', 'v1' FROM document
         RETURNING document_id",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let (status, fixed) = f
        .call(&route, &operator, Some(fix(&w, &document.to_string(), 1)))
        .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    // The recorded fix leaves the task open until program management verifies it.
    assert_eq!(fixed["status"], "fixed");
    assert_eq!(fixed["closedBy"], Value::Null);
    assert_eq!(fixed["fixDocument"]["title"], "Bucket policy change");
    assert_eq!(fixed["fixedBy"]["id"], "operator");
    assert_eq!(fixed["verifiedBy"], Value::Null);
    assert_eq!(fixed["history"][1]["kind"], "fixed");
    assert_eq!(
        fixed["history"][1]["fixDocument"]["id"],
        document.to_string()
    );
    assert_eq!(
        f.call(&route, &operator, Some(fix(&w, &document.to_string(), 1)))
            .await,
        (StatusCode::OK, fixed.clone())
    );
    let regression = json!({
        "workspaceId": w, "memberId": "operator", "requestId": "regression-after-verification",
        "title": "Recurring storage finding", "scope": "Synthetic storage",
        "testerMemberId": "tester", "remediationOwnerMemberId": "operator", "regressionOf": finding
    });
    assert_eq!(
        f.call(
            "/api/external-findings",
            &operator,
            Some(regression.clone())
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Until verified, a missing version still answers not found; once verified, another version is refused.
    let (status, _) = f
        .call(&route, &operator, Some(fix(&w, &document.to_string(), 2)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let verify = format!("/api/remediations/{id}/verify");
    let verifying = json!({"workspaceId":w,"memberId":"operator"});
    let (status, closed) = f.call(&verify, &operator, Some(verifying.clone())).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "verified");
    assert_eq!(closed["closedBy"], "evidence");
    assert_eq!(closed["fixedBy"]["id"], "operator");
    assert_eq!(closed["verifiedBy"]["id"], "operator");
    // The only member with program management verified their own fix, and the task says so.
    assert_eq!(closed["selfVerified"], true);
    assert_eq!(closed["history"][2]["kind"], "verified");
    assert_eq!(
        closed["history"][2]["fixDocument"]["id"],
        document.to_string()
    );
    assert_eq!(
        f.call(&verify, &operator, Some(verifying)).await,
        (StatusCode::OK, closed.clone())
    );
    let (status, _) = f
        .call(&route, &operator, Some(fix(&w, &document.to_string(), 2)))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, recurrence) = f
        .call("/api/external-findings", &operator, Some(regression))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{recurrence}");
    assert_ne!(recurrence["id"], finding);
    let (_, previous) = f
        .call(
            &format!("/api/external-findings/{finding}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(previous["recurrences"][0]["id"], recurrence["id"]);
    assert_eq!(previous["recurrences"][0]["earlier"], false);

    // An auditor's "exception noted" disposition gets a task; an accepted check does not.
    let noted = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(2),
            &[false],
            None,
        )
        .await;
    let accepted = f
        .google_run(
            "C04contoso",
            Utc::now() - Duration::hours(2),
            &[false],
            None,
        )
        .await;
    for (check, disposition) in [(&noted, "exception_noted"), (&accepted, "accepted")] {
        sqlx::query(
            "WITH receipt AS (
                 INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
                 VALUES ($1, $2, 'sha256:' || repeat('b', 64), '{}'::jsonb) RETURNING evidence_revision_digest)
             INSERT INTO review_dispositions (workspace_id, check_id, revision_number, disposition, rationale,
                                              reviewer_member_id, evidence_revision_digest)
             SELECT $1, $2, 1, $3::review_recorded_disposition, 'Recorded.', 'reviewer', evidence_revision_digest
             FROM receipt",
        )
        .bind(&w)
        .bind(check)
        .bind(disposition)
        .execute(&f.pool)
        .await
        .unwrap();
    }
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "noted",
                "review_disposition",
                &noted,
                "operator",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["checkId"], noted.as_str());
    let (status, body) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "accepted",
                "review_disposition",
                &accepted,
                "operator",
                &due,
            )),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
    let (_, on_check) = f
        .call(
            &format!("/api/remediations?checkId={noted}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(on_check["tasks"][0]["id"], task["id"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn exception_names_a_risk_of_its_own_workspace_and_the_risk_lists_it() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let foreign = access::random_token().unwrap();
    f.login(&foreign, "operator", Role::Operator, None).await;
    let risk = |workspace: String| {
        let pool = f.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO program_risks (workspace_id, title, risk_statement, owner_member_id,
                                            created_by_member_id, request_id)
                 VALUES ($1, 'Admin 2-Step gap', 'Admins without 2-Step Verification', 'operator', 'operator',
                         md5(random()::text)) RETURNING id",
            )
            .bind(workspace)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let foreign_risk = risk(foreign.clone()).await;
    let own_risk = risk(w.clone()).await;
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
    let body = |request: &str, risk: i64| {
        json!({"workspaceId":w,"memberId":"operator","requestId":request,"evidenceRevisionDigest":digest,
               "ownerMemberId":"owner","reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Accepted risk.",
               "expiresAt":(Utc::now() + Duration::days(30)).to_rfc3339(),"riskId":risk.to_string()})
    };
    let (status, _) = f
        .call(&route, &operator, Some(body("foreign", foreign_risk)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, created) = f.call(&route, &operator, Some(body("own", own_risk))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["exception"]["riskId"], own_risk.to_string());
    assert_eq!(created["exception"]["riskTitle"], "Admin 2-Step gap");
    let own_id = own_risk.to_string();
    let (status, risks) = f.call("/api/program/risks", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    let listed = risks["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|risk| risk["id"].as_str() == Some(own_id.as_str()))
        .unwrap();
    assert_eq!(listed["exceptions"][0]["id"], created["exception"]["id"]);
    assert_eq!(listed["exceptions"][0]["checkId"], failed.as_str());
    assert_eq!(listed["exceptions"][0]["state"], "pending");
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
    // An engagement reviewer and a tester are refused; evidence routes do not exist for a participant.
    for (cookie, member, refused) in [
        (&reviewer, "reviewer", StatusCode::FORBIDDEN),
        (&tester, "tester", StatusCode::FORBIDDEN),
        (&participant, "participant", StatusCode::FORBIDDEN),
    ] {
        let mut body = assignment(&w, "other", &failed, "operator", &due);
        body["memberId"] = json!(member);
        assert_eq!(
            f.call("/api/remediations", cookie, Some(body)).await.0,
            refused,
            "{member}"
        );
        let mut body = fix(&w, "1", 1);
        body["memberId"] = json!(member);
        assert_eq!(
            f.call(&format!("/api/remediations/{id}/fix"), cookie, Some(body))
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
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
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
    let body = fix(&foreign_workspace, "1", 1);
    let (status, _) = f
        .call(&format!("/api/remediations/{id}/fix"), &foreign, Some(body))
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
    assert_eq!(shared["sourceKind"], "github_scheduled_check");
    assert_eq!(shared["owner"]["id"], "owner");
    assert_eq!(shared["dueOn"], Value::Null);
    assert_eq!(shared["severity"], Value::Null);
    assert_eq!(shared["defaultDueOn"], Value::Null);
    assert_eq!(shared["overdue"], false);
    assert_eq!(shared["history"][0]["owner"]["id"], "owner");
    // GitHub scheduled-check tasks keep their own proof: a later scheduled run, not a recorded fix.
    let (status, _) = f
        .call(
            &format!("/api/remediations/{task}/fix"),
            &operator,
            Some(fix(&w, "1", 1)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn failed_github_change_approval_check_assigns_on_shared_remediation_path_with_meaningful_holder()
 {
    use std::num::NonZeroU64;

    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;

    let snapshot: crate::github_approval::ApprovalSnapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-15T13:00:00Z",
        "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [{
            "id": 12,
            "reviewerId": 2,
            "reviewerLogin": "octocat",
            "submittedAt": "2026-01-15T12:30:00Z",
            "state": "approved",
            "commitSha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }],
        "dismissals": []
    }))
    .unwrap();

    let mut tx = f.pool.begin().await.unwrap();
    let stored = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &crate::github_transport::Repository {
            owner: "example",
            name: "approval-demo",
        },
        NonZeroU64::new(102).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(42),
            snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Stored GitHub check description explains the exact commit mismatch.
    let (status, detail) = f
        .call(&format!("/api/checks/{}", stored.check_id), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let desc = detail["check"]["description"].as_str().unwrap();
    assert!(
        desc.contains("aaaaaaa") && desc.contains("bbbbbbb") && desc.contains("octocat"),
        "expected plain GitHub failure reason, got: {desc}"
    );

    // Due-date defaults and assignment work through the shared connector_check path.
    let (status, due_defaults) = f
        .call(
            &format!(
                "/api/remediations/due-dates?sourceKind=connector_check&sourceId={}",
                stored.check_id
            ),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{due_defaults}");

    let due = due_in(14);
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(
                &w,
                "assign-gh-102",
                &stored.check_id,
                "owner",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["provider"], "github");
    assert_eq!(task["checkId"], stored.check_id.as_str());
    assert_eq!(task["status"], "open");
    assert_eq!(task["owner"]["id"], "owner");

    // Shared list and check filter both return the task.
    let (status, by_check) = f
        .call(
            &format!("/api/remediations?checkId={}", stored.check_id),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{by_check}");
    assert_eq!(by_check["tasks"][0]["id"], task["id"]);

    // Active retention holder names the check title rather than raw "Remediation task #N".
    let (status, retention) = f
        .call(
            &format!(
                "/api/retention/records/connector_receipts/{}/status",
                stored.check_id
            ),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{retention}");
    let blocker = retention["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["kind"] == "open_remediation")
        .expect("open_remediation blocker");
    let label = blocker["label"].as_str().unwrap();
    assert!(
        label.contains("Change approval") && !label.starts_with("Remediation task #"),
        "expected meaningful holder label, got: {label}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_change_approval_targets_pull_request_and_keeps_unrelated_prs_separate() {
    use std::num::NonZeroU64;

    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    f.login(&w, "owner1", Role::Operator, None).await;
    f.login(&w, "owner2", Role::Operator, None).await;

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "payments",
    };
    let failed_snapshot = |merged_at: &str| -> crate::github_approval::ApprovalSnapshot {
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": merged_at,
            "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [],
            "dismissals": []
        }))
        .unwrap()
    };
    let passed_snapshot: crate::github_approval::ApprovalSnapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-15T15:00:00Z",
        "headSha": "cccccccccccccccccccccccccccccccccccccccc",
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [{
            "id": 99,
            "reviewerId": 2,
            "reviewerLogin": "reviewer-a",
            "submittedAt": "2026-01-15T14:30:00Z",
            "state": "approved",
            "commitSha": "cccccccccccccccccccccccccccccccccccccccc"
        }],
        "dismissals": []
    }))
    .unwrap();

    let mut tx = f.pool.begin().await.unwrap();
    let pr101 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(101).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7001),
            snapshot: failed_snapshot("2026-01-15T12:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr102 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(102).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7001),
            snapshot: failed_snapshot("2026-01-15T13:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr103 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(103).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7001),
            snapshot: passed_snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    // Make PR #103's check strictly newer than PR #101 and PR #102.
    sqlx::query("UPDATE checks SET checked_at = now() - interval '2 hours' WHERE workspace_id = $1 AND id = $2")
        .bind(&w).bind(&pr101.check_id).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE checks SET checked_at = now() - interval '1 hour' WHERE workspace_id = $1 AND id = $2")
        .bind(&w).bind(&pr102.check_id).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE checks SET checked_at = now() - interval '10 minutes' WHERE workspace_id = $1 AND id = $2")
        .bind(&w).bind(&pr103.check_id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    // Target IDs are PR-scoped (<repo_id>#<number>), not repository-wide.
    for (check_id, expected_target) in [
        (&pr101.check_id, "7001#101"),
        (&pr102.check_id, "7001#102"),
        (&pr103.check_id, "7001#103"),
    ] {
        let target: String = sqlx::query_scalar(
            "SELECT target_id FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&w)
        .bind(check_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(target, expected_target);
    }

    // Later passing PR #103 must neither block nor auto-close failed PR #101 or PR #102,
    // and separate failed PRs in the same repo get distinct tasks.
    let due = due_in(14);
    let (status, task101) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-101", &pr101.check_id, "owner1", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task101}");
    assert_eq!(task101["status"], "open");
    assert_eq!(task101["proofCheckId"], Value::Null);

    let (status, task102) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-102", &pr102.check_id, "owner1", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task102}");
    assert_eq!(task102["status"], "open");
    assert_ne!(task101["id"], task102["id"]);

    // Changing owner updates the existing task and never opens a second one.
    let (status, reassigned) = f
        .call(
            "/api/remediations",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "reassign-101",
                "sourceKind": "connector_check",
                "sourceId": pr101.check_id,
                "ownerMemberId": "owner2",
                "severity": "high",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["id"], task101["id"]);
    assert_eq!(reassigned["owner"]["id"], "owner2");

    let (status, list101) = f
        .call(
            &format!("/api/remediations?checkId={}", pr101.check_id),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list101}");
    assert_eq!(list101["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(list101["tasks"][0]["id"], task101["id"]);

    // A connector_check task proved fixed by a later complete passing check of the same subject
    // can be linked as a verified retest on an approved check exception.
    let failed_bp = f
        .google_run("C03retest", Utc::now() - Duration::hours(2), &[false], None)
        .await;
    let (status, bp_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-bp", &failed_bp, "owner1", &due)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bp_task}");
    let bp_task_id = bp_task["id"].as_str().unwrap().to_owned();

    let (_, review) = f
        .call(&format!("/api/checks/{failed_bp}/review"), &operator, None)
        .await;
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let exc_route = format!("/api/checks/{failed_bp}/exceptions");
    let (status, proposed) = f
        .call(
            &exc_route,
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "propose-bp",
                "evidenceRevisionDigest": digest,
                "ownerMemberId": "owner1",
                "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
                "reason": "Temporary exception while remediating.",
                "expiresAt": (Utc::now() + Duration::days(7)).to_rfc3339(),
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exc_id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, decided) = f
        .call(
            &format!("{exc_route}/{exc_id}/decision"),
            &approver,
            Some(json!({
                "workspaceId": w,
                "memberId": "approver",
                "requestId": "approve-bp",
                "evidenceRevisionDigest": digest,
                "decision": "approved",
                "reason": "Approved pending fix verification.",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{decided}");

    // Before a later passing check exists, linking fails with 409 remediation_not_verified.
    let retest_route = format!("{exc_route}/{exc_id}/retest");
    let (status, unverified) = f
        .call(
            &retest_route,
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "link-bp-early",
                "evidenceRevisionDigest": digest,
                "remediationId": bp_task_id,
            })),
        )
        .await;
    assert_eq!(
        (status, unverified["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_verified"))
    );

    // Record a later complete passing run of the same subject.
    let passed_bp = f
        .google_run(
            "C03retest",
            Utc::now() - Duration::minutes(5),
            &[true],
            None,
        )
        .await;
    let (status, tasks_after) = f
        .call(
            &format!("/api/remediations?checkId={failed_bp}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tasks_after}");
    assert_eq!(tasks_after["tasks"][0]["status"], "verified");
    assert_eq!(tasks_after["tasks"][0]["closedBy"], "run");
    assert_eq!(tasks_after["tasks"][0]["proofCheckId"], passed_bp);

    let (status, linked) = f
        .call(
            &retest_route,
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "link-bp-ok",
                "evidenceRevisionDigest": digest,
                "remediationId": bp_task_id,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let retest = &linked["exception"]["verifiedRetest"];
    assert_eq!(retest["remediationId"], bp_task_id);
    assert_eq!(retest["proofCheckId"], passed_bp);
    assert!(retest.get("proofRunId").is_none());
    assert!(retest.get("verifiedByMemberId").is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn migration_0217_moves_github_scheduled_tasks_to_connector_check_preserving_state_and_activity()
 {
    use std::borrow::Cow;
    use std::num::NonZeroU64;

    use sqlx::{migrate::Migrator, postgres::PgPoolOptions};

    let url = std::env::var(DATABASE).unwrap();
    let schema = format!("mig0217_{}", &access::random_token().unwrap()[..16]);
    // The current sign-in handler reads SAML policy from public while the scratch
    // schema is at 0216. Initialize that fallback even when this test runs alone.
    let admin = crate::test_support::connect_and_migrate_env(DATABASE).await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let search_path = search_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(&search_path[..]))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();

    // Migrate up to 0216 (before 0217).
    let all = &open_compliance_migrations::MIGRATOR;
    let before = Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < 217)
                .cloned()
                .collect(),
        ),
        ignore_missing: all.ignore_missing,
        locking: all.locking,
        no_tx: all.no_tx,
        table_name: all.table_name.clone(),
        create_schemas: all.create_schemas.clone(),
    };
    crate::test_support::run_migrations_without_lock_timeout(&pool, &before).await;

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
    let f = Fixture {
        pool: pool.clone(),
        app,
        workspace: access::random_token().unwrap(),
    };
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    f.login(&w, "owner1", Role::Operator, None).await;
    f.login(&w, "owner2", Role::Operator, None).await;

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "legacy",
    };
    let failed_snap = |merged_at: &str| -> crate::github_approval::ApprovalSnapshot {
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": merged_at,
            "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [],
            "dismissals": []
        }))
        .unwrap()
    };
    let passed_snap: crate::github_approval::ApprovalSnapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-17T12:00:00Z",
        "headSha": "dddddddddddddddddddddddddddddddddddddddd",
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [{
            "id": 77,
            "reviewerId": 2,
            "reviewerLogin": "reviewer-b",
            "submittedAt": "2026-01-17T11:30:00Z",
            "state": "approved",
            "commitSha": "dddddddddddddddddddddddddddddddddddddddd"
        }],
        "dismissals": []
    }))
    .unwrap();

    let mut tx = pool.begin().await.unwrap();
    let pr201 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(201).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8001),
            snapshot: failed_snap("2026-01-15T12:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr202 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(202).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8001),
            snapshot: failed_snap("2026-01-16T12:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr203 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(203).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8001),
            snapshot: passed_snap,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    // Simulate pre-0217 repository-only target_id values.
    sqlx::query(
        "UPDATE connector_check_records
         SET target_id = '8001',
             record = jsonb_set(record, '{target,id}', '\"8001\"'::jsonb, false)
         WHERE workspace_id = $1",
    )
    .bind(&w)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Seed scheduled runs and legacy github_scheduled_check tasks (one open, one verified).
    crate::github_schedule_store::configure(
        &mut tx,
        &w,
        Some(crate::github_schedule_store::Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(8001).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    for (run_id, outcome, check_id, from, due) in [
        (
            1i64,
            "failed",
            &pr201.check_id,
            "2026-01-15T00:00:00Z",
            "2026-01-16T00:00:00Z",
        ),
        (
            2i64,
            "failed",
            &pr202.check_id,
            "2026-01-16T00:00:00Z",
            "2026-01-17T00:00:00Z",
        ),
        (
            3i64,
            "passed",
            &pr203.check_id,
            "2026-01-17T00:00:00Z",
            "2026-01-18T00:00:00Z",
        ),
    ] {
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, rule_version, window_from, due_at,
                  outcome, complete, recorded_at)
             OVERRIDING SYSTEM VALUE
             VALUES ($1, $2, 2, 8001, 'github.change-approval@1', $3::timestamptz, $4::timestamptz,
                     $5::check_status, true, $4::timestamptz)",
        )
        .bind(&w)
        .bind(run_id)
        .bind(from)
        .bind(due)
        .bind(outcome)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&w)
        .bind(run_id)
        .bind(check_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    let open_task_id: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_run_id, failure_check_id, owner_member_id,
              opened_by, assigned_by, due_on)
         VALUES ($1, 'github_scheduled_check', $2, 1, $2, 'owner1', 'operator', 'operator', DATE '2026-12-31')
         RETURNING id",
    )
    .bind(&w)
    .bind(&pr201.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner1')",
    )
    .bind(&w)
    .bind(open_task_id)
    .execute(&mut *tx)
    .await
    .unwrap();

    let verified_task_id: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_run_id, failure_check_id, owner_member_id,
              opened_by, assigned_by, proof_run_id, proof_check_id, verified_by, verified_at)
         VALUES ($1, 'github_scheduled_check', $2, 2, $2, 'owner1', 'operator', 'operator',
                 3, $3, 'operator', '2026-01-18T01:00:00Z'::timestamptz)
         RETURNING id",
    )
    .bind(&w)
    .bind(&pr202.check_id)
    .bind(&pr203.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, proof_run_id, proof_check_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner1', NULL, NULL),
                ($1, $2, 'verified', 'operator', 'owner1', 3, $3)",
    )
    .bind(&w)
    .bind(verified_task_id)
    .bind(&pr203.check_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Run 0217 migration.
    crate::test_support::run_migrations_without_lock_timeout(&pool, all).await;

    // 1. Both tasks moved to connector_check, keeping owner, due date, state, proof, and history.
    let (open_kind, open_source_id, open_due, open_owner): (
        String,
        String,
        Option<chrono::NaiveDate>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT source_kind, source_id, due_on, owner_member_id
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(open_task_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_kind, "connector_check");
    assert_eq!(
        open_source_id,
        r#"["github", "github.change-approval", "8001#201"]"#
    );
    assert_eq!(
        open_due,
        Some(chrono::NaiveDate::from_ymd_opt(2026, 12, 31).unwrap())
    );
    assert_eq!(open_owner.as_deref(), Some("owner1"));

    let (ver_kind, ver_proof_run, ver_proof_check): (String, Option<i64>, Option<String>) =
        sqlx::query_as(
            "SELECT source_kind, proof_run_id, proof_check_id
             FROM remediation_tasks WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&w)
        .bind(verified_task_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ver_kind, "connector_check");
    assert_eq!(ver_proof_run, Some(3));
    assert_eq!(ver_proof_check.as_deref(), Some(pr203.check_id.as_str()));

    let migrated_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'github_remediation_migrated'",
    )
    .bind(&w)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(migrated_events, 2);

    // Activity route surfaces the migration events with a plain-English label.
    let (status, activity) = f.call("/api/workspace/activity", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let mig_entries: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "github_remediation_migrated")
        .collect();
    assert_eq!(mig_entries.len(), 2);

    // 2. Changing owner on the migrated open task keeps the SAME task ID, keeps due_on and
    //    severity: null, and never opens a second task.
    let (status, reassigned) = f
        .call(
            "/api/remediations",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "reassign-migrated",
                "sourceKind": "connector_check",
                "sourceId": pr201.check_id,
                "ownerMemberId": "owner2",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["id"], open_task_id.to_string());
    assert_eq!(reassigned["owner"]["id"], "owner2");
    assert_eq!(reassigned["severity"], Value::Null);
    assert_eq!(reassigned["dueOn"], "2026-12-31");
    assert_eq!(reassigned["history"].as_array().unwrap().len(), 2);

    // Trying to invent a severity on a migrated task is refused with 409 severity_fixed.
    let (status, refused) = f
        .call(
            "/api/remediations",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "add-sev-migrated",
                "sourceKind": "connector_check",
                "sourceId": pr201.check_id,
                "ownerMemberId": "owner1",
                "severity": "high",
            })),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("severity_fixed"))
    );

    // 3. The migrated verified task is listed by GET /api/remediations?checkId= with proofRunId
    //    and can be linked as a verified retest on an exception for pr202.
    let (status, listed_ver) = f
        .call(
            &format!("/api/remediations?checkId={}", pr202.check_id),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed_ver}");
    assert_eq!(listed_ver["tasks"][0]["id"], verified_task_id.to_string());
    assert_eq!(listed_ver["tasks"][0]["status"], "verified");
    assert_eq!(listed_ver["tasks"][0]["proofRunId"], "3");
    assert_eq!(listed_ver["tasks"][0]["proofCheckId"], pr203.check_id);

    let (_, rev202) = f
        .call(
            &format!("/api/checks/{}/review", pr202.check_id),
            &operator,
            None,
        )
        .await;
    let digest202 = rev202["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let exc_route = format!("/api/checks/{}/exceptions", pr202.check_id);
    let (status, prop) = f
        .call(
            &exc_route,
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "prop-202",
                "evidenceRevisionDigest": digest202,
                "ownerMemberId": "owner1",
                "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
                "reason": "Exception on legacy PR #202.",
                "expiresAt": (Utc::now() + Duration::days(7)).to_rfc3339(),
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{prop}");
    let exc_id = prop["exception"]["id"].as_str().unwrap().to_owned();
    let (status, _) = f
        .call(
            &format!("{exc_route}/{exc_id}/decision"),
            &approver,
            Some(json!({
                "workspaceId": w,
                "memberId": "approver",
                "requestId": "dec-202",
                "evidenceRevisionDigest": digest202,
                "decision": "approved",
                "reason": "Approved.",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, retest_resp) = f
        .call(
            &format!("{exc_route}/{exc_id}/retest"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "retest-202",
                "evidenceRevisionDigest": digest202,
                "remediationId": verified_task_id.to_string(),
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{retest_resp}");
    assert_eq!(
        retest_resp["exception"]["verifiedRetest"]["remediationId"],
        verified_task_id.to_string()
    );
    assert_eq!(
        retest_resp["exception"]["verifiedRetest"]["proofRunId"],
        "3"
    );
    assert_eq!(
        retest_resp["exception"]["verifiedRetest"]["proofCheckId"],
        pr203.check_id
    );

    drop(f);
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_change_approval_tasks_close_by_fix_document_decision_or_same_pr_pass() {
    use std::num::NonZeroU64;

    use crate::{
        connector_contract::{
            CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Target,
        },
        github_tests::rules::BRANCH_PROTECTED,
    };

    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let owner = f.login(&w, "owner", Role::Operator, None).await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "service",
    };
    let failed_snap = |merged_at: &str| -> crate::github_approval::ApprovalSnapshot {
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": merged_at,
            "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [],
            "dismissals": []
        }))
        .unwrap()
    };
    let passed_snap = |merged_at: &str| -> crate::github_approval::ApprovalSnapshot {
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": merged_at,
            "headSha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [{
                "id": 91,
                "reviewerId": 2,
                "reviewerLogin": "reviewer-a",
                "submittedAt": "2026-01-15T11:30:00Z",
                "state": "approved",
                "commitSha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }],
            "dismissals": []
        }))
        .unwrap()
    };

    let mut tx = f.pool.begin().await.unwrap();
    let pr301 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(301).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7101),
            snapshot: failed_snap("2026-01-15T12:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr302 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(302).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7101),
            snapshot: failed_snap("2026-01-15T12:30:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr303 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(303).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7101),
            snapshot: failed_snap("2026-01-15T13:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr304_pass = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(304).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7101),
            snapshot: passed_snap("2026-01-15T14:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();

    // Also seed a non-PR GitHub check (BRANCH_PROTECTED) as negative control.
    let bp_time = Utc::now() - Duration::hours(2);
    let bp_result = CheckResult::new(
        Collection {
            rule: BRANCH_PROTECTED,
            target: Target {
                id: "7101".to_owned(),
                name: "acme/service".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["acme/service".to_owned()],
                window_from: None,
                as_of: bp_time,
                collector_version: "test-collector@1",
                started_at: bp_time,
                finished_at: bp_time,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Failed,
        vec![Observation {
            key: "7101-failed".to_owned(),
            label: "Branch protection".into(),
            detail: "Branch protection is disabled on main.".into(),
            source: "acme/service".into(),
            observed_at: bp_time,
        }],
        BRANCH_PROTECTED.statement.to_owned(),
    );
    let bp_check = contract::record(&mut tx, &w, &bp_result).await.unwrap();

    for (check_id, hours_ago) in [
        (&pr301.check_id, 5),
        (&pr302.check_id, 4),
        (&pr303.check_id, 3),
        (&pr304_pass.check_id, 1),
    ] {
        sqlx::query(
            "UPDATE checks SET checked_at = now() - make_interval(hours => $3)
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&w)
        .bind(check_id)
        .bind(hours_ago)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let due = due_in(14);
    let (s, t301) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-301", &pr301.check_id, "owner", &due)),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t301}");
    let (s, t302) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-302", &pr302.check_id, "owner", &due)),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t302}");
    let (s, t303) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-303", &pr303.check_id, "owner", &due)),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t303}");
    let (s, t_bp) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "open-bp", &bp_check, "owner", &due)),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t_bp}");

    // A later passing capture of PR #304 must NOT close PR #301, #302, or #303.
    for task in [&t301, &t302, &t303] {
        assert_eq!(task["status"], "open");
        assert_eq!(task["ruleId"], "github.change-approval");
        assert_eq!(task["connectorDisconnected"], false);
        assert_eq!(task["proofCheckId"], Value::Null);
    }
    let id301 = t301["id"].as_str().unwrap().to_owned();
    let id302 = t302["id"].as_str().unwrap().to_owned();
    let id303 = t303["id"].as_str().unwrap().to_owned();
    let id_bp = t_bp["id"].as_str().unwrap().to_owned();

    // Seed an evidence document version for the fix-document closure path.
    let doc_id: i64 = sqlx::query_scalar(
        "WITH document AS (
             INSERT INTO evidence_documents (workspace_id, title, classification, owner_member_id,
                                             created_by_member_id, request_id)
             VALUES ($1, 'Post-merge review sign-off', 'internal', 'operator', 'owner', 'doc-301')
             RETURNING id)
         INSERT INTO evidence_document_versions (workspace_id, document_id, version, content_digest, size_bytes,
                                                 content_type, file_name, uploaded_by_member_id, request_id)
         SELECT $1, id, 1, repeat('c', 64), 42, 'text/plain', 'signoff.txt', 'owner', 'doc-301-v1' FROM document
         RETURNING document_id",
    )
    .bind(&w)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // Path 1: Fix document + send-back + independent verification closes PR #301.
    let (s, fixed301) = f
        .call(
            &format!("/api/remediations/{id301}/fix"),
            &owner,
            Some(json!({
                "workspaceId": w,
                "memberId": "owner",
                "documentId": doc_id.to_string(),
                "documentVersion": 1,
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{fixed301}");
    assert_eq!(fixed301["status"], "fixed");
    assert_eq!(fixed301["closedBy"], Value::Null);
    assert_eq!(
        fixed301["fixDocument"]["title"],
        "Post-merge review sign-off"
    );

    // Self-verification is refused when another program manager exists.
    let (s, self_ver) = f
        .call(
            &format!("/api/remediations/{id301}/verify"),
            &owner,
            Some(json!({"workspaceId": w, "memberId": "owner"})),
        )
        .await;
    assert_eq!(
        (s, self_ver["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_self_verification"))
    );

    // Decision close is refused while a fix document is awaiting verification.
    let (s, close_while_fixed) = f
        .call(
            &format!("/api/remediations/{id301}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Skip verify"})),
        )
        .await;
    assert_eq!(
        (s, close_while_fixed["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_fix_recorded"))
    );

    // Sending back returns the task to open.
    let (s, sent_back) = f
        .call(
            &format!("/api/remediations/{id301}/send-back"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "reason": "Include reviewer timestamp in the note.",
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{sent_back}");
    assert_eq!(sent_back["status"], "open");
    assert_eq!(sent_back["fixDocument"], Value::Null);

    // Re-record fix and verify independently as operator.
    let (s, _) = f
        .call(
            &format!("/api/remediations/{id301}/fix"),
            &owner,
            Some(json!({
                "workspaceId": w,
                "memberId": "owner",
                "documentId": doc_id.to_string(),
                "documentVersion": 1,
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, verified301) = f
        .call(
            &format!("/api/remediations/{id301}/verify"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{verified301}");
    assert_eq!(verified301["status"], "verified");
    assert_eq!(verified301["closedBy"], "evidence");
    assert_eq!(verified301["selfVerified"], false);
    assert_eq!(verified301["proofCheckId"], Value::Null);

    // Settled PR #301 cannot be reopened as a duplicate task.
    let (s, reopen301) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "reopen-301", &pr301.check_id, "owner", &due)),
        )
        .await;
    assert_eq!(
        (s, reopen301["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );

    // Path 2: Recorded decision with a note closes PR #302 while GitHub is connected.
    let (s, closed302) = f
        .call(
            &format!("/api/remediations/{id302}/close"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "note": "Emergency hotfix approved in incident channel; documented in post-incident review.",
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{closed302}");
    assert_eq!(closed302["status"], "verified");
    assert_eq!(closed302["closedBy"], "decision");
    assert_eq!(
        closed302["closureNote"],
        "Emergency hotfix approved in incident channel; documented in post-incident review."
    );
    assert!(closed302.get("closedConnectorDisconnectedAt").is_none());

    // Decision-closed PR #302 must NOT appear in closures_without_proof.
    let mut tx = f.pool.begin().await.unwrap();
    let without_proof =
        crate::remediation_tasks::store::closures_without_proof(&mut tx, &w, &pr302.check_id)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert!(
        without_proof.is_empty(),
        "decision close must not be without proof"
    );

    // Neither PR #301 nor PR #302 appears as an open failed check in My work.
    let (s, my_work) = f.call("/api/my-work", &operator, None).await;
    assert_eq!(s, StatusCode::OK, "{my_work}");
    let work_json = my_work.to_string();
    assert!(
        !work_json.contains(&pr301.check_id),
        "evidence-closed PR #301 should clear from My work failed checks"
    );
    assert!(
        !work_json.contains(&pr302.check_id),
        "decision-closed PR #302 should clear from My work failed checks"
    );

    // Path 3: A later complete passing capture of the SAME PR (#303) verifies PR #303's task
    // and can be linked as a verified retest on an approved exception.
    let mut tx = f.pool.begin().await.unwrap();
    let pr303_pass = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(303).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(7101),
            snapshot: passed_snap("2026-01-15T13:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET checked_at = now() - interval '5 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(&pr303_pass.check_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (s, listed303) = f
        .call(
            &format!("/api/remediations?checkId={}", pr303.check_id),
            &operator,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{listed303}");
    assert_eq!(listed303["tasks"][0]["status"], "verified");
    assert_eq!(listed303["tasks"][0]["closedBy"], "run");
    assert_eq!(listed303["tasks"][0]["proofCheckId"], pr303_pass.check_id);

    // Already proven by same-PR passing capture -> cannot record fix or close by decision.
    let (s, fix_after_pass) = f
        .call(
            &format!("/api/remediations/{id303}/fix"),
            &owner,
            Some(json!({
                "workspaceId": w,
                "memberId": "owner",
                "documentId": doc_id.to_string(),
                "documentVersion": 1,
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{fix_after_pass}");
    let (s, close_after_pass) = f
        .call(
            &format!("/api/remediations/{id303}/close"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator", "note": "Late decision"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{close_after_pass}");

    // Same-PR passing capture links cleanly as verified retest on an approved exception.
    let digest303 = f.digest(&pr303.check_id, &operator).await;
    let exc_route = format!("/api/checks/{}/exceptions", pr303.check_id);
    let (s, prop) = f
        .call(
            &exc_route,
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "prop-303",
                "evidenceRevisionDigest": digest303,
                "ownerMemberId": "owner",
                "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
                "reason": "Exception while re-capturing PR #303.",
                "expiresAt": (Utc::now() + Duration::days(7)).to_rfc3339(),
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prop}");
    let exc_id = prop["exception"]["id"].as_str().unwrap().to_owned();
    let (s, _) = f
        .call(
            &format!("{exc_route}/{exc_id}/decision"),
            &approver,
            Some(json!({
                "workspaceId": w,
                "memberId": "approver",
                "requestId": "dec-303",
                "evidenceRevisionDigest": digest303,
                "decision": "approved",
                "reason": "Approved.",
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, linked) = f
        .call(
            &format!("{exc_route}/{exc_id}/retest"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "retest-303",
                "evidenceRevisionDigest": digest303,
                "remediationId": id303,
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{linked}");
    assert_eq!(
        linked["exception"]["verifiedRetest"]["proofCheckId"],
        pr303_pass.check_id
    );

    // Negative control: non-PR GitHub check (BRANCH_PROTECTED) still refuses fix document and
    // refuses decision close while GitHub is connected.
    let (s, bp_fix) = f
        .call(
            &format!("/api/remediations/{id_bp}/fix"),
            &owner,
            Some(json!({
                "workspaceId": w,
                "memberId": "owner",
                "documentId": doc_id.to_string(),
                "documentVersion": 1,
            })),
        )
        .await;
    assert_eq!(
        (s, bp_fix["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible"))
    );
    let (s, bp_close) = f
        .call(
            &format!("/api/remediations/{id_bp}/close"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "note": "Should be refused while connected.",
            })),
        )
        .await;
    assert_eq!(
        (s, bp_close["error"].as_str()),
        (StatusCode::CONFLICT, Some("connector_connected"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn migration_0217_deduplicates_open_pr_tasks_realigns_first_failure_and_supports_closures() {
    use std::borrow::Cow;
    use std::num::NonZeroU64;

    use sqlx::{migrate::Migrator, postgres::PgPoolOptions};

    let url = std::env::var(DATABASE).unwrap();
    let schema = format!("mig0217d_{}", &access::random_token().unwrap()[..16]);
    // The current sign-in handler reads SAML policy from public while the scratch
    // schema is at 0216. Initialize that fallback even when this test runs alone.
    let admin = crate::test_support::connect_and_migrate_env(DATABASE).await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let search_path = search_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(&search_path[..]))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();

    // Migrate up to 0216 (before 0217).
    let all = &open_compliance_migrations::MIGRATOR;
    let before = Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < 217)
                .cloned()
                .collect(),
        ),
        ignore_missing: all.ignore_missing,
        locking: all.locking,
        no_tx: all.no_tx,
        table_name: all.table_name.clone(),
        create_schemas: all.create_schemas.clone(),
    };
    crate::test_support::run_migrations_without_lock_timeout(&pool, &before).await;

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
    let f = Fixture {
        pool: pool.clone(),
        app,
        workspace: access::random_token().unwrap(),
    };
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    let owner1 = f.login(&w, "owner1", Role::Operator, None).await;
    f.login(&w, "owner2", Role::Operator, None).await;

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "legacy",
    };
    let failed_snap = |merged_at: &str| -> crate::github_approval::ApprovalSnapshot {
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": merged_at,
            "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [],
            "dismissals": []
        }))
        .unwrap()
    };

    // Seed two captures of PR #401 (C1 earlier, C2 later), one capture of PR #402 (C_402), and
    // one capture of PR #403 (C_403) in the same repository (8002).
    let mut tx = pool.begin().await.unwrap();
    let pr401_c1 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(401).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8002),
            snapshot: failed_snap("2026-01-10T10:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    // Second capture of the SAME PR #401 with a post-merge review event (still failed because the
    // review was submitted after merge, but produces a distinct check_id via capture_identity).
    let failed_post_merge_snap: crate::github_approval::ApprovalSnapshot =
        serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": "2026-01-10T10:00:00Z",
            "headSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [{
                "id": 501,
                "reviewerId": 2,
                "reviewerLogin": "late-reviewer",
                "submittedAt": "2026-01-10T15:00:00Z",
                "state": "approved",
                "commitSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }],
            "dismissals": []
        }))
        .unwrap();
    let pr401_c2 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(401).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8002),
            snapshot: failed_post_merge_snap,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_ne!(pr401_c1.check_id, pr401_c2.check_id);
    let pr402 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(402).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8002),
            snapshot: failed_snap("2026-01-12T10:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    let pr403 = crate::github_store::store_capture(
        &mut tx,
        None,
        &w,
        &repo,
        NonZeroU64::new(403).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(8002),
            snapshot: failed_snap("2026-01-13T10:00:00Z"),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();

    // Give each check distinct checked_at timestamps.
    for (check_id, ts) in [
        (&pr401_c1.check_id, "2026-01-10T11:00:00Z"),
        (&pr401_c2.check_id, "2026-01-11T11:00:00Z"),
        (&pr402.check_id, "2026-01-12T11:00:00Z"),
        (&pr403.check_id, "2026-01-13T11:00:00Z"),
    ] {
        sqlx::query(
            "UPDATE checks SET checked_at = $3::timestamptz WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&w)
        .bind(check_id)
        .bind(ts)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    // Simulate pre-0217 repository-only target_id values.
    sqlx::query(
        "UPDATE connector_check_records
         SET target_id = '8002',
             record = jsonb_set(record, '{target,id}', '\"8002\"'::jsonb, false)
         WHERE workspace_id = $1",
    )
    .bind(&w)
    .execute(&mut *tx)
    .await
    .unwrap();

    crate::github_schedule_store::configure(
        &mut tx,
        &w,
        Some(crate::github_schedule_store::Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(8002).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    for (run_id, check_id, from, due) in [
        (
            10i64,
            &pr401_c1.check_id,
            "2026-01-10T00:00:00Z",
            "2026-01-11T00:00:00Z",
        ),
        (
            11i64,
            &pr401_c2.check_id,
            "2026-01-11T00:00:00Z",
            "2026-01-12T00:00:00Z",
        ),
        (
            12i64,
            &pr403.check_id,
            "2026-01-13T00:00:00Z",
            "2026-01-14T00:00:00Z",
        ),
    ] {
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, rule_version, window_from, due_at,
                  outcome, complete, recorded_at)
             OVERRIDING SYSTEM VALUE
             VALUES ($1, $2, 2, 8002, 'github.change-approval@1', $3::timestamptz, $4::timestamptz,
                     'failed'::check_status, true, $4::timestamptz)",
        )
        .bind(&w)
        .bind(run_id)
        .bind(from)
        .bind(due)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&w)
        .bind(run_id)
        .bind(check_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    // Duplicate open tasks for PR #401: T1 (older github_scheduled_check on C1) and T2 (newer
    // github_scheduled_check on C2), each with history and request receipts.
    let t1_keep: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_run_id, failure_check_id, owner_member_id,
              opened_by, opened_at, assigned_by)
         VALUES ($1, 'github_scheduled_check', $2, 10, $2, 'owner1',
                 'operator', '2026-01-10T12:00:00Z'::timestamptz, 'operator')
         RETURNING id",
    )
    .bind(&w)
    .bind(&pr401_c1.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner1')",
    )
    .bind(&w)
    .bind(t1_keep)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_requests (workspace_id, actor_member_id, request_id, task_id, owner_member_id)
         VALUES ($1, 'operator', 'dup-req-1', $2, 'owner1')",
    )
    .bind(&w)
    .bind(t1_keep)
    .execute(&mut *tx)
    .await
    .unwrap();

    let t2_drop: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_run_id, failure_check_id, owner_member_id,
              opened_by, opened_at, assigned_by)
         VALUES ($1, 'github_scheduled_check', $2, 11, $2, 'owner2',
                 'operator', '2026-01-11T12:00:00Z'::timestamptz, 'operator')
         RETURNING id",
    )
    .bind(&w)
    .bind(&pr401_c2.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner2')",
    )
    .bind(&w)
    .bind(t2_drop)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_requests (workspace_id, actor_member_id, request_id, task_id, owner_member_id)
         VALUES ($1, 'operator', 'dup-req-2', $2, 'owner2')",
    )
    .bind(&w)
    .bind(t2_drop)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Pre-0217 repo-scoped connector_check task on PR #402 with stale cross-PR first_failure_check_id
    // pointing at PR #401's capture (pr401_c1).
    let t_402: i64 = sqlx::query_scalar(
        r#"INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_check_id, first_failure_check_id,
              owner_member_id, opened_by, assigned_by, severity, default_due_on, due_on)
         VALUES ($1, 'connector_check', '["github", "github.change-approval", "8002"]', $2, $3,
                 'owner1', 'operator', 'operator', 'high', DATE '2027-01-31', DATE '2027-01-31')
         RETURNING id"#,
    )
    .bind(&w)
    .bind(&pr402.check_id)
    .bind(&pr401_c1.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner1')",
    )
    .bind(&w)
    .bind(t_402)
    .execute(&mut *tx)
    .await
    .unwrap();

    // A second migrated legacy task on PR #403 (with NULL due_on and NULL severity) to test
    // decision closure on migrated tasks.
    let t_403: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, failure_run_id, failure_check_id, owner_member_id,
              opened_by, assigned_by)
         VALUES ($1, 'github_scheduled_check', $2, 12, $2, 'owner1', 'operator', 'operator')
         RETURNING id",
    )
    .bind(&w)
    .bind(&pr403.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, owner_member_id)
         VALUES ($1, $2, 'assigned', 'operator', 'owner1')",
    )
    .bind(&w)
    .bind(t_403)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Run 0217 migration.
    crate::test_support::run_migrations_without_lock_timeout(&pool, all).await;

    // 1. Duplicate open PR #401 tasks collapsed onto T1 (oldest); T2 is deleted; all history and
    //    request receipts moved onto T1.
    let open_401_ids: Vec<i64> = sqlx::query_scalar(
        r#"SELECT id FROM remediation_tasks
           WHERE workspace_id = $1
             AND source_kind = 'connector_check'
             AND source_id = '["github", "github.change-approval", "8002#401"]'
           ORDER BY id"#,
    )
    .bind(&w)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(open_401_ids, vec![t1_keep]);

    let hist_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remediation_task_history WHERE workspace_id = $1 AND task_id = $2",
    )
    .bind(&w)
    .bind(t1_keep)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(hist_count, 2);

    let req_task_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT task_id FROM remediation_task_requests
         WHERE workspace_id = $1 AND request_id IN ('dup-req-1', 'dup-req-2')
         ORDER BY request_id",
    )
    .bind(&w)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(req_task_ids, vec![t1_keep, t1_keep]);

    // Reassigning via capture C2 updates T1 and never opens or leaves a second task.
    let (s, reassigned_c2) = f
        .call(
            "/api/remediations",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "reassign-via-c2",
                "sourceKind": "connector_check",
                "sourceId": pr401_c2.check_id,
                "ownerMemberId": "owner1",
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{reassigned_c2}");
    assert_eq!(reassigned_c2["id"], t1_keep.to_string());

    // 2. Stale cross-PR first_failure_check_id on T_402 was realigned from PR #401 to PR #402.
    let (src_402, first_402): (String, Option<String>) = sqlx::query_as(
        "SELECT source_id, first_failure_check_id FROM remediation_tasks
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(t_402)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        src_402,
        r#"["github", "github.change-approval", "8002#402"]"#
    );
    assert_eq!(first_402.as_deref(), Some(pr402.check_id.as_str()));

    let (s, listed_402) = f
        .call(
            &format!("/api/remediations?checkId={}", pr402.check_id),
            &operator,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{listed_402}");
    assert_eq!(listed_402["tasks"][0]["failedAt"], "2026-01-12T11:00:00Z");

    // 3. Migrated legacy tasks (with due_on = NULL, severity = NULL) can close via BOTH fix
    //    document + independent verification (T1) AND recorded decision with note (T_403).
    let doc_id: i64 = sqlx::query_scalar(
        "WITH document AS (
             INSERT INTO evidence_documents (workspace_id, title, classification, owner_member_id,
                                             created_by_member_id, request_id)
             VALUES ($1, 'Legacy PR #401 remediation proof', 'internal', 'operator', 'owner1', 'doc-401')
             RETURNING id)
         INSERT INTO evidence_document_versions (workspace_id, document_id, version, content_digest, size_bytes,
                                                 content_type, file_name, uploaded_by_member_id, request_id)
         SELECT $1, id, 1, repeat('d', 64), 32, 'text/plain', 'proof.txt', 'owner1', 'doc-401-v1' FROM document
         RETURNING document_id",
    )
    .bind(&w)
    .fetch_one(&pool)
    .await
    .unwrap();

    let (s, mig_fixed) = f
        .call(
            &format!("/api/remediations/{t1_keep}/fix"),
            &owner1,
            Some(json!({
                "workspaceId": w,
                "memberId": "owner1",
                "documentId": doc_id.to_string(),
                "documentVersion": 1,
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{mig_fixed}");
    assert_eq!(mig_fixed["status"], "fixed");
    assert_eq!(mig_fixed["overdue"], false);

    let (s, mig_verified) = f
        .call(
            &format!("/api/remediations/{t1_keep}/verify"),
            &operator,
            Some(json!({"workspaceId": w, "memberId": "operator"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{mig_verified}");
    assert_eq!(mig_verified["status"], "verified");
    assert_eq!(mig_verified["closedBy"], "evidence");
    assert_eq!(mig_verified["severity"], Value::Null);

    let (s, mig_decided) = f
        .call(
            &format!("/api/remediations/{t_403}/close"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "note": "Closed by decision after post-merge review confirmation.",
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{mig_decided}");
    assert_eq!(mig_decided["status"], "verified");
    assert_eq!(mig_decided["closedBy"], "decision");
    assert_eq!(
        mig_decided["closureNote"],
        "Closed by decision after post-merge review confirmation."
    );
    assert!(mig_decided.get("closedConnectorDisconnectedAt").is_none());

    drop(f);
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn list_remediation_tasks_status_open_returns_older_open_tasks_past_twenty_closed_tasks_and_exposes_control_review()
 {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;

    // 1. Open an older control_review task via a needs_work control review.
    let (status, control) = f
        .call(
            "/api/controls",
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "ctrl-open-1",
                "title": "Quarterly access review",
                "objective": "Review all privileged access every quarter.",
                "scope": "Production systems",
                "ownerMemberId": "owner",
                "applicability": "applicable",
                "nextReviewOn": "2027-03-01",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let (status, review_resp) = f
        .call(
            &format!("/api/controls/{control_id}/reviews"),
            &operator,
            Some(json!({
                "workspaceId": w,
                "memberId": "operator",
                "requestId": "rev-open-1",
                "expectedRevision": 1,
                "outcome": "needs_work",
                "note": "Two dormant admin accounts still active.",
                "remediation": {
                    "ownerMemberId": "owner",
                    "severity": "high",
                }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{review_resp}");
    let review_id = review_resp["review"]["id"].as_str().unwrap().to_owned();

    // 2. Create and close 22 newer connector_check tasks (exceeding PAGE_SIZE = 20) by recording
    //    a later complete passing run for each tenant.
    let due = due_in(14);
    for idx in 0..22 {
        let tenant = format!("C03closed{idx:02}");
        let failed = f
            .google_run(&tenant, Utc::now() - Duration::hours(2), &[false], None)
            .await;
        let (status, opened) = f
            .call(
                "/api/remediations",
                &operator,
                Some(assignment(
                    &w,
                    &format!("closed-task-{idx}"),
                    &failed,
                    "owner",
                    &due,
                )),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{opened}");
        f.google_run(&tenant, Utc::now() - Duration::minutes(5), &[true], None)
            .await;
    }

    // Unfiltered page 1 holds only the 20 newest closed tasks, hiding the older open task.
    let (status, unfiltered) = f.call("/api/remediations", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{unfiltered}");
    let page1 = unfiltered["tasks"].as_array().unwrap();
    assert_eq!(page1.len(), 20);
    assert!(page1.iter().all(|t| t["status"] == "verified"));

    // status=open returns the older open control_review task with its controlReview link payload.
    let (status, open_only) = f
        .call("/api/remediations?status=open", &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{open_only}");
    let open_tasks = open_only["tasks"].as_array().unwrap();
    assert_eq!(open_tasks.len(), 1);
    assert_eq!(open_tasks[0]["sourceKind"], "control_review");
    assert_eq!(open_tasks[0]["status"], "open");
    assert_eq!(open_tasks[0]["controlReview"]["controlId"], control_id);
    assert_eq!(open_tasks[0]["controlReview"]["controlRevision"], 1);
    assert_eq!(open_tasks[0]["controlReview"]["reviewId"], review_id);

    // status=closed returns closed tasks only.
    let (status, closed_only) = f
        .call("/api/remediations?status=closed", &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{closed_only}");
    let closed_tasks = closed_only["tasks"].as_array().unwrap();
    assert_eq!(closed_tasks.len(), 20);
    assert!(closed_tasks.iter().all(|t| t["status"] == "verified"));
}

mod ad_hoc;
mod assignee_check;
mod disconnected_connector;
mod exception_coverage;
mod exception_coverage_races;
mod exception_lapsed;
mod exception_length;
mod exception_undecidable;
mod not_applicable;
mod severity;
