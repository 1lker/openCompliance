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

// Seed the 0216 rows directly. The live capture path also checks alert eligibility,
// which reads accepted_resources starting with migration 0532.
async fn seed_0216_capture(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    repository_id: u64,
    number: u64,
    snapshot: crate::github_approval::ApprovalSnapshot,
) -> crate::github_store::StoredCapture {
    use std::num::NonZeroU64;

    use crate::connector_contract::github;

    let repository = "acme/legacy";
    let number = NonZeroU64::new(number).unwrap();
    let evaluation = crate::github_approval::evaluate(&snapshot);
    let record = json!({
        "formatVersion": 1,
        "repositoryId": repository_id,
        "repository": repository,
        "pullRequest": number,
        "evaluation": evaluation,
        "snapshot": snapshot,
        "reviewFailure": null,
        "dismissalFailure": null,
    });
    let (check_id, _) = crate::github_store::capture_identity(record.clone()).unwrap();
    let outcome = evaluation.outcome;
    let coverage = github::coverage(&snapshot, None, None);
    let checked_at = sqlx::query_scalar(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Change approval', $3, $4, statement_timestamp(), $5::text::check_status,
                 'Independent approval before merge')
         RETURNING checked_at",
    )
    .bind(workspace)
    .bind(&check_id)
    .bind(crate::github_approval::explain(&snapshot, number))
    .bind(repository)
    .bind(github::outcome(&coverage, outcome).as_str())
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_change_captures (workspace_id, check_id, record) VALUES ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(&check_id)
    .bind(record)
    .execute(&mut *connection)
    .await
    .unwrap();

    let mut collection = github::collection(
        NonZeroU64::new(repository_id),
        repository,
        number,
        coverage,
        checked_at,
        crate::github_approval::RULE_VERSION_V1,
    );
    // Until 0217 the target was the repository, with the PR only in the requested scope.
    collection.target.id = repository_id.to_string();
    let result = github::result(collection, outcome, vec![]);
    contract::record_capture(connection, workspace, &check_id, &result)
        .await
        .unwrap();
    crate::github_store::StoredCapture { check_id, outcome }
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
    let mut before = Migrator {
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
    let pr201 =
        seed_0216_capture(&mut tx, &w, 8001, 201, failed_snap("2026-01-15T12:00:00Z")).await;
    let pr202 =
        seed_0216_capture(&mut tx, &w, 8001, 202, failed_snap("2026-01-16T12:00:00Z")).await;
    let pr203 = seed_0216_capture(&mut tx, &w, 8001, 203, passed_snap).await;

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

    // Pause the same upgrade just before connector removal, while its records are still valid.
    const REMOVE_HEROKU: i64 = 573;
    let index = all
        .migrations
        .iter()
        .position(|m| m.version == REMOVE_HEROKU)
        .unwrap();
    before.migrations = Cow::Owned(all.migrations[..index].to_vec());
    crate::test_support::run_migrations_without_lock_timeout(&pool, &before).await;
    removed_connector::seed(&f).await;
    before.migrations = Cow::Owned(all.migrations[..=index].to_vec());
    crate::test_support::run_migrations_without_lock_timeout(&pool, &before).await;
    // The retention route this reads through is today's, so it needs today's schema.
    crate::test_support::run_migrations_without_lock_timeout(&pool, all).await;
    removed_connector::verify(&f, &operator).await;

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

    // A member who still sees the earlier owner, or no task, does not take it from the new one.
    for (request, expected) in [("stale-owner", "owner1"), ("stale-none", "")] {
        let (status, refused) = f
            .call(
                "/api/remediations",
                &operator,
                Some(json!({
                    "workspaceId": w,
                    "memberId": "operator",
                    "requestId": request,
                    "sourceKind": "connector_check",
                    "sourceId": pr201.check_id,
                    "ownerMemberId": "operator",
                    "expectedOwnerMemberId": expected,
                })),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::CONFLICT, Some("revision_changed"))
        );
    }
    let (_, kept) = f
        .call(
            &format!("/api/remediations?checkId={}", pr201.check_id),
            &operator,
            None,
        )
        .await;
    assert_eq!(kept["tasks"][0]["owner"]["id"], "owner2");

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
    let pr401_c1 =
        seed_0216_capture(&mut tx, &w, 8002, 401, failed_snap("2026-01-10T10:00:00Z")).await;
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
    let pr401_c2 = seed_0216_capture(&mut tx, &w, 8002, 401, failed_post_merge_snap).await;
    assert_ne!(pr401_c1.check_id, pr401_c2.check_id);
    let pr402 =
        seed_0216_capture(&mut tx, &w, 8002, 402, failed_snap("2026-01-12T10:00:00Z")).await;
    let pr403 =
        seed_0216_capture(&mut tx, &w, 8002, 403, failed_snap("2026-01-13T10:00:00Z")).await;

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
            Some(json!({"workspaceId": w, "memberId": "operator", "expectedFixedAt": mig_fixed["fixedAt"]})),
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

mod ad_hoc;
mod disconnected_connector;
mod exception_coverage;
mod exception_coverage_races;
mod exception_lapsed;
mod exception_length;
mod exception_undecidable;
mod removed_connector;
mod severity;
